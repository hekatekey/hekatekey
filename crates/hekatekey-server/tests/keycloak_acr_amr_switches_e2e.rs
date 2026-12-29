//! `oidc-acr-mapper` and `oidc-amr-mapper` choose which tokens carry `acr`
//! and `amr`. A missing switch is off. An explicit `"false"` stays off and
//! does not fall back. Introspection of `acr` falls back to the access
//! switch only when its own key is absent. `amr` is never on introspection
//! or UserInfo. On a lightweight access token, `acr` is present only when
//! `lightweight.claim` is exactly `"true"`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Map, Value};

const USE_LIGHTWEIGHT: &str = "client.use.lightweight.access.token.enabled";

// req: oidc-acr-amr-mapper
#[tokio::test(flavor = "multi_thread")]
async fn acr_and_amr_switches_choose_the_token() {
    let Some(world) = world("kc_acr_amr_switches").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);

    let baseline = places(&world, &browser, true).await;
    expect(
        &baseline, "default", "present", "present", "present", "absent",
    );
    expect_amr(&baseline, "default", "absent", "absent", "absent");

    let acr = find_acr(&world).await;
    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(false),
            introspection: Some(false),
            lightweight: None,
        },
    )
    .await;
    let amr = add_amr(
        &world,
        Amr {
            access: Some(false),
            id: Some(true),
        },
    )
    .await;
    let split = places(&world, &browser, true).await;
    expect(&split, "split", "present", "absent", "absent", "absent");
    expect_amr(&split, "split", "absent", "present", "absent");

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(false),
            id: Some(false),
            introspection: Some(true),
            lightweight: None,
        },
    )
    .await;
    put_amr(
        &world,
        &amr,
        Amr {
            access: Some(true),
            id: Some(false),
        },
    )
    .await;
    let flipped = places(&world, &browser, true).await;
    expect(&flipped, "flipped", "absent", "absent", "present", "absent");
    expect_amr(&flipped, "flipped", "present", "absent", "absent");

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(false),
            introspection: None,
            lightweight: None,
        },
    )
    .await;
    put_amr(
        &world,
        &amr,
        Amr {
            access: None,
            id: Some(true),
        },
    )
    .await;
    let fallback = places(&world, &browser, true).await;
    expect(
        &fallback, "fallback", "present", "absent", "present", "absent",
    );
    expect_amr(&fallback, "fallback", "absent", "present", "absent");

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(false),
            id: Some(false),
            introspection: Some(false),
            lightweight: None,
        },
    )
    .await;
    put_amr(
        &world,
        &amr,
        Amr {
            access: None,
            id: None,
        },
    )
    .await;
    let cleared = places(&world, &browser, true).await;
    expect(&cleared, "cleared", "absent", "absent", "absent", "absent");
    expect_amr(&cleared, "cleared", "absent", "absent", "absent");

    let enabled = world
        .set_client(json!({ "attributes": { USE_LIGHTWEIGHT: "true" } }))
        .await;
    assert_eq!(enabled.status, 204, "enable lightweight");
    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(true),
            introspection: Some(true),
            lightweight: None,
        },
    )
    .await;
    let light = places(&world, &browser, false).await;
    expect(
        &light,
        "lightweight",
        "absent",
        "present",
        "present",
        "skipped",
    );

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(true),
            introspection: Some(true),
            lightweight: Some("true"),
        },
    )
    .await;
    let kept = places(&world, &browser, false).await;
    expect(
        &kept,
        "lightweight on",
        "present",
        "present",
        "present",
        "skipped",
    );

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(true),
            introspection: Some(true),
            lightweight: Some("false"),
        },
    )
    .await;
    let off = places(&world, &browser, false).await;
    expect(
        &off,
        "lightweight false",
        "absent",
        "present",
        "present",
        "skipped",
    );

    put_acr(
        &world,
        &acr,
        Acr {
            access: Some(true),
            id: Some(true),
            introspection: Some(true),
            lightweight: Some("TRUE"),
        },
    )
    .await;
    let letters = places(&world, &browser, false).await;
    expect(
        &letters,
        "lightweight TRUE",
        "absent",
        "present",
        "present",
        "skipped",
    );

    world.done().await;
}

struct Acr {
    access: Option<bool>,
    id: Option<bool>,
    introspection: Option<bool>,
    lightweight: Option<&'static str>,
}

struct Amr {
    access: Option<bool>,
    id: Option<bool>,
}

struct Seen {
    access_acr: &'static str,
    id_acr: &'static str,
    intro_acr: &'static str,
    userinfo_acr: &'static str,
    access_amr: &'static str,
    id_amr: &'static str,
    intro_amr: &'static str,
    userinfo_amr: &'static str,
}

fn expect(seen: &Seen, label: &str, access: &str, id: &str, intro: &str, userinfo: &str) {
    assert_eq!(seen.access_acr, access, "{label}: acr on the access token");
    assert_eq!(seen.id_acr, id, "{label}: acr on the id token");
    assert_eq!(seen.intro_acr, intro, "{label}: acr on introspection");
    assert_eq!(seen.userinfo_acr, userinfo, "{label}: acr on userinfo");
}

fn expect_amr(seen: &Seen, label: &str, access: &str, id: &str, intro: &str) {
    assert_eq!(seen.access_amr, access, "{label}: amr on the access token");
    assert_eq!(seen.id_amr, id, "{label}: amr on the id token");
    assert_eq!(seen.intro_amr, intro, "{label}: amr on introspection");
    assert_eq!(seen.userinfo_amr, "absent", "{label}: amr on userinfo");
}

struct MapperIds {
    scope: String,
    mapper: String,
}

async fn find_acr(world: &World) -> MapperIds {
    let scopes = read(world, "/client-scopes").await;
    let scope = id_named(&scopes, "acr");
    assert_eq!(scope.is_empty(), false, "the acr client scope");
    let path = format!("/client-scopes/{scope}/protocol-mappers/models");
    let models = read(world, &path).await;
    let mapper = id_named(&models, "acr loa level");
    assert_eq!(mapper.is_empty(), false, "the builtin acr mapper");
    MapperIds { scope, mapper }
}

async fn put_acr(world: &World, ids: &MapperIds, switches: Acr) {
    let path = format!(
        "/client-scopes/{}/protocol-mappers/models/{}",
        ids.scope, ids.mapper
    );
    let body = mapper(
        "acr loa level",
        "oidc-acr-mapper",
        &ids.mapper,
        acr_config(&switches),
    );
    let updated = world.admin(Method::PUT, &path, body).await;
    assert_eq!(updated.status, 204, "acr mapper update");
}

async fn add_amr(world: &World, switches: Amr) -> String {
    let path = format!("/clients/{}/protocol-mappers/models", world.client);
    let body = mapper("amr", "oidc-amr-mapper", "", amr_config(&switches));
    let made = world.admin(Method::POST, &path, body).await;
    assert_eq!(made.status, 201, "amr mapper create");
    made.header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

async fn put_amr(world: &World, id: &str, switches: Amr) {
    let path = format!("/clients/{}/protocol-mappers/models/{id}", world.client);
    let body = mapper("amr", "oidc-amr-mapper", id, amr_config(&switches));
    let updated = world.admin(Method::PUT, &path, body).await;
    assert_eq!(updated.status, 204, "amr mapper update");
}

fn mapper(name: &str, kind: &str, id: &str, config: Value) -> Value {
    let mut body = json!({
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": kind,
        "config": config,
    });
    if !id.is_empty() {
        body["id"] = json!(id);
    }
    body
}

fn acr_config(switches: &Acr) -> Value {
    let mut config = Map::new();
    flag(&mut config, "access.token.claim", switches.access);
    flag(&mut config, "id.token.claim", switches.id);
    flag(
        &mut config,
        "introspection.token.claim",
        switches.introspection,
    );
    flag(&mut config, "userinfo.token.claim", Some(false));
    if let Some(lightweight) = switches.lightweight {
        config.insert("lightweight.claim".into(), json!(lightweight));
    }
    Value::Object(config)
}

fn amr_config(switches: &Amr) -> Value {
    let mut config = Map::new();
    flag(&mut config, "access.token.claim", switches.access);
    flag(&mut config, "id.token.claim", switches.id);
    flag(&mut config, "userinfo.token.claim", Some(false));
    Value::Object(config)
}

fn flag(config: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(value) = value {
        let text = if value { "true" } else { "false" };
        config.insert(key.to_string(), json!(text));
    }
}

fn id_named(list: &Value, name: &str) -> String {
    list.as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == name))
        .and_then(|item| item["id"].as_str())
        .unwrap_or("")
        .to_string()
}

async fn read(world: &World, path: &str) -> Value {
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "owner token");
    let access = token.body["access_token"].as_str().unwrap_or("");
    let answer =
        send(bearer(access).get(world.app.url(&format!("/admin/realms/acme{path}")))).await;
    assert_eq!(answer.status, 200, "admin read");
    answer.body
}

async fn places(world: &World, browser: &Browser, userinfo: bool) -> Seen {
    let tokens = sign_in(world, browser).await;
    let access = payload(&tokens.0);
    let id = payload(&tokens.1);
    let intro = introspect(world, &tokens.0).await;
    let info = if userinfo {
        userinfo_body(world, &tokens.0).await
    } else {
        Value::Null
    };
    Seen {
        access_acr: spot(&access, "acr", "string"),
        id_acr: spot(&id, "acr", "string"),
        intro_acr: spot(&intro, "acr", "string"),
        userinfo_acr: if userinfo {
            spot(&info, "acr", "string")
        } else {
            "skipped"
        },
        access_amr: spot(&access, "amr", "array"),
        id_amr: spot(&id, "amr", "array"),
        intro_amr: spot(&intro, "amr", "array"),
        userinfo_amr: if userinfo {
            spot(&info, "amr", "array")
        } else {
            "absent"
        },
    }
}

fn spot(body: &Value, name: &str, kind: &str) -> &'static str {
    if body.is_null() {
        return "unavailable";
    }
    match body.get(name) {
        None => "absent",
        Some(value) if kind == "string" && value.is_string() => "present",
        Some(value) if kind == "array" && value.is_array() => "present",
        Some(_) => "wrong-shape",
    }
}

async fn sign_in(world: &World, browser: &Browser) -> (String, String) {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = if let Landing::Page(page) = landing {
        assert_eq!(page.has("input[name=password]"), true, "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status");
    let string = |name: &str| {
        tokens
            .body
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    (string("access_token"), string("id_token"))
}

fn payload(token: &str) -> Value {
    if token.split('.').count() < 2 {
        return Value::Null;
    }
    decode_jwt(token).1
}

async fn introspect(world: &World, token: &str) -> Value {
    let answer = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/token/introspect"),
            )
            .basic_auth("web", Some("web-secret"))
            .form(&[("token", token)]),
    )
    .await;
    if answer.status != 200 {
        return Value::Null;
    }
    answer.body
}

async fn userinfo_body(world: &World, token: &str) -> Value {
    let answer = send(
        bearer(token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await;
    if answer.status != 200 {
        return Value::Null;
    }
    answer.body
}
