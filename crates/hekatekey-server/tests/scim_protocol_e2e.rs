//! The SCIM protocol surface over HTTP: discovery, authentication and
//! authorization, error bodies, versioning, media types, `/Me`, and
//! resources conforming to the schemas `/Schemas` publishes.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde_json::{json, Value};
use testing::scim::*;

macro_rules! scim_setup {
    ($label:expr) => {
        scim_setup!($label, json!({}))
    };
    ($label:expr, $settings:expr) => {
        match setup_with($label, $settings).await {
            Some(pair) => pair,
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

// req: rfc7643-5-a, rfc7643-5-b, rfc7643-5-c, rfc7643-5-d, rfc7643-5-e, rfc7643-5-f, rfc7643-5-g, rfc7643-5-h
// req: rfc7644-4-a, rfc7644-3.7-a, rfc7644-3.7.4-a, rfc7643-2.3.4-a
#[tokio::test(flavor = "multi_thread")]
async fn the_service_provider_config_is_public_and_complete() {
    let (scim, db) = scim_setup!("scim_spc");
    // No credential needed.
    let resp = send(reqwest::Client::new().get(scim.url("/ServiceProviderConfig"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let config = &resp.body;
    assert_eq!(
        config["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"])
    );
    for feature in ["patch", "changePassword", "sort", "etag", "filter", "bulk"] {
        assert_eq!(config[feature]["supported"], true, "{feature}");
    }
    assert!(config["filter"]["maxResults"].is_u64());
    assert!(config["bulk"]["maxOperations"].is_u64());
    assert!(config["bulk"]["maxPayloadSize"].is_u64());
    assert_eq!(config["bulk"]["maxOperations"], 100);
    assert_eq!(config["bulk"]["maxPayloadSize"], 1_048_576);
    let schemes = config["authenticationSchemes"].as_array().unwrap();
    assert!(!schemes.is_empty());
    for scheme in schemes {
        for field in ["type", "name", "description"] {
            assert!(
                scheme[field].as_str().is_some_and(|v| !v.is_empty()),
                "{field}"
            );
        }
    }
    assert_eq!(config["meta"]["resourceType"], "ServiceProviderConfig");
    // The limits follow the settings; bulk can be turned off.
    db.cleanup().await;
    let (scim, db) = scim_setup!(
        "scim_spc_off",
        json!({ "scim": { "maxResults": 50, "bulk": { "maxOperations": 0 } } })
    );
    let config = scim.get("/ServiceProviderConfig").await.body;
    assert_eq!(config["bulk"]["supported"], false);
    assert_eq!(config["filter"]["maxResults"], 50);
    scim.post(
        "/Bulk",
        json!({ "schemas": [BULK_REQUEST], "Operations": [] }),
    )
    .await
    .assert_error(501, None);
    db.cleanup().await;
}

// req: rfc7644-4-b, rfc7644-4-c, rfc7644-4-d, rfc7644-4-e, rfc7644-3.1-b
// req: rfc7643-6-a, rfc7643-6-b, rfc7643-6-c, rfc7643-6-d, rfc7643-6-e
// req: rfc7643-7-a, rfc7643-7-b, rfc7643-7-c, rfc7643-7-d, rfc7643-2.3.8-b
#[tokio::test(flavor = "multi_thread")]
async fn resource_types_and_schemas_describe_what_is_served() {
    let (scim, db) = scim_setup!("scim_discovery");
    let anonymous = reqwest::Client::new();
    let types = send(anonymous.get(scim.url("/ResourceTypes"))).await;
    assert_eq!(types.status, 200, "{}", types.text);
    assert_eq!(types.body["schemas"], json!([LIST_RESPONSE]));
    assert_eq!(types.body["totalResults"], 2);
    let schemas = send(anonymous.get(scim.url("/Schemas"))).await;
    assert_eq!(schemas.body["schemas"], json!([LIST_RESPONSE]));
    let schema_ids: Vec<&str> = schemas.body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(schema_ids, [USER_SCHEMA, ENTERPRISE, GROUP_SCHEMA]);
    assert!(schema_ids
        .iter()
        .all(|id| !id.starts_with("urn:ietf:params:scim:api:")));

    for resource_type in types.body["Resources"].as_array().unwrap() {
        for field in ["id", "name", "endpoint", "description", "schema"] {
            assert!(
                resource_type[field].as_str().is_some_and(|v| !v.is_empty()),
                "{field}"
            );
        }
        assert!(schema_ids.contains(&resource_type["schema"].as_str().unwrap()));
        for extension in resource_type["schemaExtensions"].as_array().unwrap() {
            assert!(schema_ids.contains(&extension["schema"].as_str().unwrap()));
            assert!(extension["required"].is_boolean());
        }
        let name = resource_type["name"].as_str().unwrap();
        let one = scim.get(&format!("/ResourceTypes/{name}")).await;
        assert_eq!(&one.body, resource_type);
    }
    // meta.resourceType names a ResourceType.
    let user = scim.user("mo").await;
    assert_eq!(user["meta"]["resourceType"], "User");

    for schema in schemas.body["Resources"].as_array().unwrap() {
        for field in ["id", "name", "description"] {
            assert!(
                schema[field].as_str().is_some_and(|v| !v.is_empty()),
                "{field}"
            );
        }
        fn check(attribute: &Value, depth: usize) {
            for field in [
                "name",
                "type",
                "description",
                "mutability",
                "returned",
                "uniqueness",
            ] {
                assert!(attribute[field].is_string(), "{attribute}: {field}");
            }
            for field in ["multiValued", "required"] {
                assert!(attribute[field].is_boolean(), "{attribute}: {field}");
            }
            if attribute["type"] == "complex" {
                assert_eq!(depth, 0, "a complex attribute inside a complex attribute");
                for sub in attribute["subAttributes"].as_array().unwrap() {
                    check(sub, depth + 1);
                }
            } else {
                assert!(attribute["caseExact"].is_boolean(), "{attribute}");
            }
        }
        for attribute in schema["attributes"].as_array().unwrap() {
            check(attribute, 0);
        }
        let id = schema["id"].as_str().unwrap();
        assert_eq!(&scim.get(&format!("/Schemas/{id}")).await.body, schema);
    }
    // Paging and sorting parameters are ignored; a filter is refused.
    let ignored = scim.get("/Schemas?startIndex=2&count=1&sortBy=name").await;
    assert_eq!(ignored.body, schemas.body);
    let ignored = scim.get("/ResourceTypes?count=0").await;
    assert_eq!(ignored.body, types.body);
    for path in ["/Schemas", "/ResourceTypes"] {
        scim.get(&format!("{path}?filter={}", enc("name eq \"User\"")))
            .await
            .assert_error(403, None);
    }
    scim.get("/Schemas/urn:nope").await.assert_error(404, None);
    db.cleanup().await;
}

// req: rfc7644-2-c, rfc7644-3.12-a, rfc7644-3.12-b, rfc7644-3.12-c, rfc7644-3.2-c, rfc7644-7.4-c
#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_expired_and_revoked_credentials_get_401_with_a_challenge() {
    let (scim, db) = scim_setup!("scim_authn");
    let resp = send(reqwest::Client::new().get(scim.url("/Users"))).await;
    resp.assert_error(401, None);
    assert_eq!(
        resp.header("www-authenticate").as_deref(),
        Some("Bearer realm=\"hekatekey\"")
    );
    assert_eq!(resp.header("content-type").as_deref(), Some(SCIM_JSON));
    let resp =
        send(bearer("wsscim_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").get(scim.url("/Users")))
            .await;
    resp.assert_error(401, None);
    assert!(resp
        .header("www-authenticate")
        .unwrap()
        .contains("invalid_token"));
    let resp = send(bearer("garbage").get(scim.url("/Users"))).await;
    resp.assert_error(401, None);

    // An expired token stops working.
    let minted = mint(
        &scim.app,
        &scim.owner,
        &scim.org,
        json!({ "name": "short", "expiresInDays": 1 }),
    )
    .await;
    let short = bearer(minted["token"].as_str().unwrap());
    assert_eq!(send(short.get(scim.url("/Users"))).await.status, 200);
    sqlx::query("UPDATE hekatekey_scim_tokens SET expires_at = now() - interval '1 second' WHERE token_id = $1::uuid")
        .bind(minted["tokenId"].as_str().unwrap())
        .execute(scim.app.state.pool())
        .await
        .unwrap();
    send(short.get(scim.url("/Users")))
        .await
        .assert_error(401, None);

    // A revoked one too, at once.
    let listed = send(
        scim.owner.get(
            scim.app
                .url(&format!("/admin/organizations/{}/scim-tokens", scim.org)),
        ),
    )
    .await;
    assert_eq!(listed.status, 200);
    assert!(
        !listed.text.contains(&scim.token),
        "tokens are listed without their secret"
    );
    let token_id = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "idp")
        .unwrap()["tokenId"]
        .as_str()
        .unwrap()
        .to_string();
    let revoked = send(scim.owner.delete(scim.app.url(&format!(
        "/admin/organizations/{}/scim-tokens/{token_id}",
        scim.org
    ))))
    .await;
    assert_eq!(revoked.status, 204, "{}", revoked.text);
    scim.get("/Users").await.assert_error(401, None);
    // Lifetimes are bounded by the setting.
    let resp = send(
        scim.owner
            .post(
                scim.app
                    .url(&format!("/admin/organizations/{}/scim-tokens", scim.org)),
            )
            .json(&json!({ "name": "forever", "expiresInDays": 100000 })),
    )
    .await;
    assert_eq!(resp.status, 400, "{}", resp.text);
    db.cleanup().await;
}

/// An access token for the owner's session.
async fn owner_access_token(scim: &Scim) -> String {
    let resp = send(scim.owner.post(scim.app.url("/auth/token"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body["access_token"].as_str().unwrap().to_string()
}

// req: rfc7644-2-d, rfc7644-2-e, rfc7644-2-f, rfc7644-7.7-c, rfc7644-2.1-a
#[tokio::test(flavor = "multi_thread")]
async fn each_caller_maps_to_a_subject_and_a_policy() {
    let (scim, db) = scim_setup!(
        "scim_authz",
        json!({
            "scopeCatalog": ["reports:read", "scim"],
            "roleScopes": { "owner": ["scim"], "admin": ["scim"], "member": ["scim", "reports:read"], "viewer": [] }
        })
    );
    // A read-only token reads but cannot write.
    let minted = mint(
        &scim.app,
        &scim.owner,
        &scim.org,
        json!({ "name": "auditor", "readOnly": true }),
    )
    .await;
    let reader = bearer(minted["token"].as_str().unwrap());
    assert_eq!(send(reader.get(scim.url("/Users"))).await.status, 200);
    let resp = send(
        reader
            .post(scim.url("/Users"))
            .json(&json!({ "schemas": [USER_SCHEMA], "userName": "x@example.com" })),
    )
    .await;
    resp.assert_error(403, None);

    // A token of one organization is nobody in another.
    let (other_owner, me) = signup(&scim.app, "boss@other.example", "Other").await;
    let other_org = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = send(
        scim.http
            .get(scim.app.url(&format!("/scim/v2/{other_org}/Users"))),
    )
    .await;
    resp.assert_error(404, None);
    // Nor can another organization's admin mint tokens here.
    let resp = send(
        other_owner
            .post(
                scim.app
                    .url(&format!("/admin/organizations/{}/scim-tokens", scim.org)),
            )
            .json(&json!({ "name": "sneaky" })),
    )
    .await;
    assert_eq!(resp.status, 404, "{}", resp.text);

    // An access token with the `scim` scope works for an owner...
    let access = owner_access_token(&scim).await;
    let resp = send(bearer(&access).get(scim.url("/Users"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let created = send(bearer(&access).post(scim.url("/Users")).json(
        &json!({ "schemas": [USER_SCHEMA], "userName": "nia@example.com", "password": PASSWORD }),
    ))
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    // ...and the audit event names the user who did it.
    let audit = send(
        scim.owner.get(
            scim.app
                .url("/organizations/current/audit-events?eventType=scim_user_created"),
        ),
    )
    .await;
    let event = &audit.body["events"][0];
    assert_eq!(
        event["actorUserId"],
        scim.owner_id.as_str(),
        "{}",
        audit.text
    );
    assert_eq!(event["metadata"]["channel"], "scim");

    // ...but not for a member, even one holding the scope: SCIM changes
    // other people.
    let nia = browser();
    let login = send(
        nia.post(scim.app.url("/auth/login"))
            .json(&json!({ "email": "nia@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
    let tokens = send(nia.post(scim.app.url("/auth/token"))).await;
    let member_access = tokens.body["access_token"].as_str().unwrap();
    send(bearer(member_access).get(scim.url("/Users")))
        .await
        .assert_error(403, None);

    // An API key needs the scope.
    let key = send(
        scim.owner
            .post(scim.app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "reports", "scopes": ["reports:read"] })),
    )
    .await;
    let resp = send(bearer(key.body["key"].as_str().unwrap()).get(scim.url("/Users"))).await;
    resp.assert_error(403, None);
    assert!(resp
        .header("www-authenticate")
        .unwrap()
        .contains("insufficient_scope"));
    let key = send(
        scim.owner
            .post(scim.app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "provisioner", "scopes": ["scim"] })),
    )
    .await;
    assert_eq!(
        send(bearer(key.body["key"].as_str().unwrap()).get(scim.url("/Users")))
            .await
            .status,
        200
    );
    db.cleanup().await;
}

// req: rfc7644-3.13-a, rfc7644-1.3-a
#[tokio::test(flavor = "multi_thread")]
async fn only_version_2_is_served() {
    let (scim, db) = scim_setup!("scim_version");
    for version in ["v1", "v3", "V2.1"] {
        let resp = send(
            scim.http
                .get(scim.app.url(&format!("/scim/{version}/{}/Users", scim.org))),
        )
        .await;
        resp.assert_error(400, Some("invalidVers"));
    }
    send(
        scim.http
            .get(scim.app.url(&format!("/scim/v2/{}/Nope", scim.org))),
    )
    .await
    .assert_error(404, None);
    // The base URL an administrator configures has no query string.
    let listed = send(
        scim.owner.get(
            scim.app
                .url(&format!("/admin/organizations/{}/scim-tokens", scim.org)),
        ),
    )
    .await;
    let base = listed.body[0]["scimBaseUrl"].as_str().unwrap();
    assert!(!base.contains('?'));
    assert_eq!(base, scim.url(""));
    assert!(base.ends_with(&format!("/scim/v2/{}", scim.org)));
    db.cleanup().await;
}

// req: rfc7643-2.3.8-a
#[tokio::test(flavor = "multi_thread")]
async fn attributes_may_come_in_any_order() {
    let (scim, db) = scim_setup!("scim_order");
    // `schemas` last, sub-attributes in unusual orders.
    let raw = format!(
        r#"{{"emails":[{{"primary":true,"type":"work","value":"ord@example.com"}}],"name":{{"familyName":"Er","givenName":"Ord"}},"userName":"ord","schemas":["{USER_SCHEMA}"]}}"#
    );
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(raw),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.body["name"]["givenName"], "Ord");
    let id = resp.body["id"].as_str().unwrap();
    let raw = r#"{"Operations":[{"value":"Guide","path":"title","op":"add"}],"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]}"#;
    let resp = send(
        scim.http
            .patch(scim.url(&format!("/Users/{id}")))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(raw),
    )
    .await;
    assert_eq!(resp.body["title"], "Guide", "{}", resp.text);
    db.cleanup().await;
}

// req: rfc7644-3.8-a, rfc7644-3.8-b, rfc7644-3.8-c, rfc7644-8.1-a
#[tokio::test(flavor = "multi_thread")]
async fn bodies_are_utf8_json_in_either_media_type() {
    let (scim, db) = scim_setup!("scim_media");
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, "application/scim+json; charset=utf-8")
            .header(ACCEPT, SCIM_JSON)
            .body(json!({ "schemas": [USER_SCHEMA], "userName": "zoë", "displayName": "Zoë Ünïcode 日本", "emails": [{ "value": "zoe@example.com" }] }).to_string()),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.header("content-type").as_deref(), Some(SCIM_JSON));
    assert_eq!(resp.body["displayName"], "Zoë Ünïcode 日本");
    // No charset: UTF-8 is assumed.
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(json!({ "schemas": [USER_SCHEMA], "userName": "åsa", "emails": [{ "value": "asa@example.com" }] }).to_string()),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.body["userName"], "åsa");
    assert_eq!(
        resp.header("content-type").as_deref(),
        Some("application/json")
    );
    let resp = send(scim.http.get(scim.url("/Users")).header(ACCEPT, "*/*")).await;
    assert_eq!(resp.header("content-type").as_deref(), Some(SCIM_JSON));
    // Other encodings and broken JSON are refused.
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, "application/scim+json; charset=iso-8859-1")
            .body(b"{\"schemas\":[],\"userName\":\"\xe5sa\"}".to_vec()),
    )
    .await;
    assert_eq!(resp.status, 415, "{}", resp.text);
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(b"{\"userName\":\"\xe5sa\"}".to_vec()),
    )
    .await;
    resp.assert_error(400, Some("invalidSyntax"));
    let resp = send(
        scim.http
            .post(scim.url("/Users"))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body("{nope"),
    )
    .await;
    resp.assert_error(400, Some("invalidSyntax"));
    db.cleanup().await;
}

// req: rfc7644-3.11-a
#[tokio::test(flavor = "multi_thread")]
async fn me_is_not_implemented() {
    let (scim, db) = scim_setup!("scim_me");
    scim.get("/Me").await.assert_error(501, None);
    scim.patch(
        "/Me",
        json!([{ "op": "add", "path": "title", "value": "x" }]),
    )
    .await
    .assert_error(501, None);
    db.cleanup().await;
}

/// Checks `resource` against `schema` (from `/Schemas`): known attribute
/// names only, simple attributes carry no sub-attributes, types match,
/// dateTimes are xsd:dateTime, integers have no fraction.
fn conforms(resource: &Value, attributes: &[Value], path: &str) {
    let object = resource.as_object().unwrap();
    for (key, value) in object {
        let Some(def) = attributes.iter().find(|a| a["name"] == key.as_str()) else {
            continue;
        };
        let values: Vec<&Value> = if def["multiValued"] == true {
            value
                .as_array()
                .unwrap_or_else(|| panic!("{path}.{key} is multi-valued"))
                .iter()
                .collect()
        } else {
            vec![value]
        };
        for value in values {
            match def["type"].as_str().unwrap() {
                "complex" => {
                    assert!(value.is_object(), "{path}.{key}");
                    conforms(
                        value,
                        def["subAttributes"].as_array().unwrap(),
                        &format!("{path}.{key}"),
                    );
                }
                "boolean" => assert!(value.is_boolean(), "{path}.{key}"),
                "integer" => assert!(value.is_i64() || value.is_u64(), "{path}.{key}"),
                "dateTime" => assert!(
                    value
                        .as_str()
                        .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok()),
                    "{path}.{key}"
                ),
                _ => assert!(value.is_string(), "{path}.{key} is simple: {value}"),
            }
        }
    }
}

// req: rfc7643-1.2-a, rfc7643-2.1-b, rfc7643-2.4-a, rfc7643-2.4-b, rfc7643-3-e, rfc7643-3.1-f
#[tokio::test(flavor = "multi_thread")]
async fn every_resource_conforms_to_the_published_schemas() {
    let (scim, db) = scim_setup!("scim_conformance");
    let user = scim
        .create_user(json!({
            // Schemas in any order.
            "schemas": [ENTERPRISE, USER_SCHEMA],
            "userName": "opal",
            "name": { "givenName": "Opal", "familyName": "Ng" },
            "emails": [
                { "value": "opal@example.com", "type": "work", "primary": true },
                { "value": "opal@home.example", "type": "home" }
            ],
            "phoneNumbers": [{ "value": "+1 555 0100", "type": "mobile" }],
            "addresses": [{ "locality": "Hollywood", "country": "us", "type": "work" }],
            ENTERPRISE: { "employeeNumber": "7", "manager": { "value": scim.owner_id } }
        }))
        .await;
    scim.group("Crew", &[user["id"].as_str().unwrap()]).await;
    let schemas = scim.get("/Schemas").await.body;
    let definition = |id: &str| -> Vec<Value> {
        schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == id)
            .unwrap()["attributes"]
            .as_array()
            .unwrap()
            .clone()
    };
    let root = scim.get("").await.body;
    for resource in root["Resources"].as_array().unwrap() {
        let kind = resource["meta"]["resourceType"].as_str().unwrap();
        let (core, extension) = if kind == "User" {
            (definition(USER_SCHEMA), Some(definition(ENTERPRISE)))
        } else {
            (definition(GROUP_SCHEMA), None)
        };
        conforms(resource, &core, kind);
        if let (Some(extension), Some(values)) = (extension, resource.get(ENTERPRISE)) {
            conforms(values, &extension, "enterprise");
        }
        for key in resource.as_object().unwrap().keys() {
            let known = key == "schemas"
                || key == "id"
                || key == "externalId"
                || key == "meta"
                || key == ENTERPRISE
                || core.iter().any(|a| a["name"] == key.as_str());
            assert!(known, "{kind}: unknown attribute {key}");
        }
        // At most one primary per multi-valued attribute.
        for value in resource.as_object().unwrap().values() {
            if let Some(items) = value.as_array() {
                let primaries = items.iter().filter(|i| i["primary"] == true).count();
                assert!(primaries <= 1, "{resource}");
            }
        }
    }
    let got = scim
        .get(&format!("/Users/{}", user["id"].as_str().unwrap()))
        .await
        .body;
    assert_eq!(got["schemas"], json!([USER_SCHEMA, ENTERPRISE]));
    assert_eq!(got["addresses"][0]["country"], "US");
    assert_eq!(got["id"], user["id"], "stable across reads");
    db.cleanup().await;
}
