//! Extra authorization parameters become client-session notes
//! `client_request_param_<name>`. A session-note mapper reads that note.
//! At most five are kept. A blank value is ignored. A known protocol
//! parameter (`state`, `display`) is not stored again. A refresh of the
//! grant still carries the note.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

const NOTE: &str = "oidc-usersessionmodel-note-mapper";

// req: oidc-client-request-param
#[tokio::test(flavor = "multi_thread")]
async fn extra_authorize_parameters_reach_the_session_note_mapper() {
    let Some(world) = world("kc_request_params").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    add_note(
        &world,
        "custom",
        "client_request_param_custom",
        "custom_claim",
    )
    .await;
    add_note(
        &world,
        "marked",
        "client_request_param_marked",
        "marked_claim",
    )
    .await;
    add_note(&world, "one", "client_request_param_one", "one_claim").await;
    add_note(&world, "four", "client_request_param_four", "four_claim").await;
    add_note(&world, "five", "client_request_param_five", "five_claim").await;
    add_note(&world, "blank", "client_request_param_blank", "blank_claim").await;
    add_note(
        &world,
        "display",
        "client_request_param_display",
        "display_claim",
    )
    .await;
    add_note(&world, "state", "client_request_param_state", "state_claim").await;

    let tokens = sign_in(&world, &browser).await;
    let access = payload(&tokens.access);
    assert_eq!(
        text(&access, "custom_claim"),
        Some("hello"),
        "custom on the access token"
    );
    assert_eq!(
        text(&access, "marked_claim"),
        Some("hello"),
        "control characters stripped"
    );
    assert_eq!(text(&access, "one_claim"), Some("1"), "within the five");
    assert_eq!(text(&access, "four_claim"), Some("4"), "the fifth extra");
    assert_eq!(
        text(&access, "five_claim"),
        None,
        "the sixth extra is dropped"
    );
    assert_eq!(
        text(&access, "blank_claim"),
        None,
        "a blank value is ignored"
    );
    assert_eq!(
        text(&access, "display_claim"),
        None,
        "display is not stored again"
    );
    assert_eq!(
        text(&access, "state_claim"),
        None,
        "state is not stored again"
    );

    let id = payload(&tokens.id);
    assert_eq!(
        text(&id, "custom_claim"),
        Some("hello"),
        "custom on the id token"
    );
    let intro = introspect(&world, &tokens.access).await;
    assert_eq!(
        text(&intro, "custom_claim"),
        Some("hello"),
        "custom on introspection"
    );
    let info = userinfo(&world, &tokens.access).await;
    assert_eq!(
        text(&info, "custom_claim"),
        Some("hello"),
        "custom on userinfo"
    );

    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens.refresh.as_str()),
        ])
        .await;
    assert_eq!(refreshed.status, 200, "refresh status");
    let again = refreshed
        .body
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert_eq!(
        text(&payload(again), "custom_claim"),
        Some("hello"),
        "custom on the refreshed access token"
    );
}

async fn add_note(world: &World, name: &str, note: &str, claim: &str) {
    let path = format!("/clients/{}/protocol-mappers/models", world.client);
    let body = json!({
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": NOTE,
        "config": {
            "user.session.note": note,
            "claim.name": claim,
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "true",
        }
    });
    let made = world.admin(Method::POST, &path, body).await;
    assert_eq!(made.status, 201, "note mapper {name}");
}

struct Issued {
    access: String,
    id: String,
    refresh: String,
}

async fn sign_in(world: &World, browser: &Browser) -> Issued {
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .add("blank", "   ")
        .add("custom", "hello")
        .add("marked", "hel\u{0001}lo")
        .add("one", "1")
        .add("two", "2")
        .add("four", "4")
        .add("five", "5")
        .add("display", "page");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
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
    Issued {
        access: string("access_token"),
        id: string("id_token"),
        refresh: string("refresh_token"),
    }
}

fn payload(token: &str) -> Value {
    if token.split('.').count() < 2 {
        return Value::Null;
    }
    decode_jwt(token).1
}

fn text<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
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

async fn userinfo(world: &World, token: &str) -> Value {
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
