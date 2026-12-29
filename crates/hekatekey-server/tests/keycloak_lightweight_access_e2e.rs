//! With `client.use.lightweight.access.token.enabled` on, a mapper claim is
//! on the access token only when `lightweight.claim` is `true`. UserInfo
//! refuses that token until `allow.userinfo.with.lightweight.access.token`
//! is on.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

const LIGHTWEIGHT: &str = "Lightweight access token not allowed for userinfo endpoint";
const USE_LIGHTWEIGHT: &str = "client.use.lightweight.access.token.enabled";
const ALLOW_USERINFO: &str = "allow.userinfo.with.lightweight.access.token";

// req: oidc-lightweight-access-token
#[tokio::test(flavor = "multi_thread")]
async fn a_lightweight_access_token_omits_claims_and_userinfo_refuses_it() {
    let Some(world) = world("kc_lightweight_access").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let mapper = add_dept(&world, false).await;
    let browser = Browser::new(&world.app);
    let regular = sign_in(&world, &browser).await;
    assert_eq!(
        has_dept(&regular.access),
        true,
        "dept is on a normal access token"
    );
    assert_eq!(sub_is_string(&regular.access), true, "sub is a string");
    assert_eq!(jti_is_uuid_v4(&regular.access), true, "jti stays a uuid");
    assert_eq!(
        userinfo_label(&world, &regular.access).await,
        "accepted",
        "userinfo accepts a normal access token"
    );
    assert_eq!(
        introspection_has_dept(&world, &regular.access).await,
        true,
        "introspection has dept"
    );

    let enabled = set_flags(&world, "True", None).await;
    assert_eq!(
        enabled.status, 204,
        "enable lightweight: {}",
        enabled.status
    );
    assert_eq!(
        userinfo_label(&world, &regular.access).await,
        "accepted",
        "a token issued before the flag stays a normal access token"
    );

    let light = sign_in(&world, &browser).await;
    assert_eq!(
        has_dept(&light.access),
        false,
        "dept stays on a lightweight access token when lightweight.claim is off"
    );
    assert_eq!(
        sub_is_string(&light.access),
        true,
        "sub stays on a lightweight token"
    );
    assert_eq!(
        jti_is_uuid_v4(&light.access),
        true,
        "a lightweight jti stays a uuid"
    );
    assert_eq!(
        introspection_has_dept(&world, &light.access).await,
        true,
        "introspection keeps dept when the access token drops it"
    );
    assert_eq!(
        userinfo_label(&world, &light.access).await,
        "rejected",
        "userinfo accepts a lightweight access token"
    );

    let refreshed = refresh(&world, &regular.refresh).await;
    assert_eq!(
        has_dept(&refreshed.access),
        false,
        "a refresh after the flag still carries dept"
    );
    assert_eq!(
        userinfo_label(&world, &refreshed.access).await,
        "rejected",
        "userinfo accepts a refreshed lightweight access token"
    );

    set_lightweight(&world, &mapper, true).await;
    let kept = sign_in(&world, &browser).await;
    assert_eq!(
        has_dept(&kept.access),
        true,
        "lightweight.claim puts dept back on the access token"
    );
    assert_eq!(
        userinfo_label(&world, &kept.access).await,
        "rejected",
        "lightweight.claim also allows userinfo"
    );

    let allowed = set_flags(&world, "True", Some("TRUE")).await;
    assert_eq!(allowed.status, 204, "allow userinfo: {}", allowed.status);
    assert_eq!(
        userinfo_label(&world, &kept.access).await,
        "accepted",
        "the issuing client allows userinfo for a lightweight access token"
    );
    assert_eq!(
        allowed.header("hekatekey-without-effect"),
        None,
        "the lightweight attributes still have no effect"
    );
    world.done().await;
}

struct Issued {
    access: String,
    refresh: String,
}

fn dept(lightweight: bool) -> Value {
    json!({
        "name": "dept",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {
            "claim.name": "dept",
            "claim.value": "ops",
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "userinfo.token.claim": "false",
            "introspection.token.claim": "true",
            "lightweight.claim": if lightweight { "true" } else { "false" }
        }
    })
}

fn models(world: &World) -> String {
    format!("/clients/{}/protocol-mappers/models", world.client)
}

fn mapper_path(world: &World, id: &str) -> String {
    format!("{}/{}", models(world), id)
}

async fn add_dept(world: &World, lightweight: bool) -> String {
    let made = world
        .admin(Method::POST, &models(world), dept(lightweight))
        .await;
    assert_eq!(made.status, 201, "mapper status {}", made.status);
    made.header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

async fn set_lightweight(world: &World, id: &str, lightweight: bool) {
    let mut body = dept(lightweight);
    body["id"] = json!(id);
    let updated = world
        .admin(Method::PUT, &mapper_path(world, id), body)
        .await;
    assert_eq!(updated.status, 204, "mapper update {}", updated.status);
}

async fn set_flags(
    world: &World,
    use_lightweight: &str,
    allow: Option<&str>,
) -> hekatekey_server::testing::scim::Resp {
    let mut attributes = json!({ USE_LIGHTWEIGHT: use_lightweight });
    if let Some(allow) = allow {
        attributes[ALLOW_USERINFO] = json!(allow);
    }
    world.set_client(json!({ "attributes": attributes })).await
}

async fn sign_in(world: &World, browser: &Browser) -> Issued {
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
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    issued(&tokens.body)
}

async fn refresh(world: &World, refresh_token: &str) -> Issued {
    let tokens = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await;
    assert_eq!(tokens.status, 200, "refresh status {}", tokens.status);
    issued(&tokens.body)
}

fn issued(body: &Value) -> Issued {
    let string = |name: &str| {
        body.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    Issued {
        access: string("access_token"),
        refresh: string("refresh_token"),
    }
}

fn payload(token: &str) -> Value {
    if token.split('.').count() < 2 {
        return Value::Null;
    }
    decode_jwt(token).1
}

fn has_dept(token: &str) -> bool {
    payload(token).get("dept").is_some()
}

fn sub_is_string(token: &str) -> bool {
    payload(token).get("sub").is_some_and(Value::is_string)
}

fn jti_is_uuid_v4(token: &str) -> bool {
    let payload = payload(token);
    let Some(jti) = payload.get("jti").and_then(Value::as_str) else {
        return false;
    };
    let bytes = jti.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[14] == b'4'
        && bytes[18] == b'-'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        && bytes[23] == b'-'
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => true,
            _ => byte.is_ascii_hexdigit(),
        })
}

async fn introspection_has_dept(world: &World, token: &str) -> bool {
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
    answer.status == 200 && answer.body.get("dept").is_some()
}

async fn userinfo_label(world: &World, token: &str) -> &'static str {
    let answer = send(
        bearer(token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await;
    let error = answer
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("");
    let description = answer
        .body
        .get("error_description")
        .and_then(Value::as_str)
        .unwrap_or("");
    match (answer.status, error, description) {
        (401, "invalid_token", LIGHTWEIGHT) => "rejected",
        (200, _, _) if answer.body.get("sub").is_some_and(Value::is_string) => "accepted",
        _ => "other",
    }
}
