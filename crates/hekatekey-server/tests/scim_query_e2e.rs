//! SCIM queries over HTTP: filters (every operator, grouping, complex
//! attribute filters, case exactness), sorting, paging, `attributes` and
//! `excludedAttributes`, POST `/.search`, server-root queries, and the
//! `tooMany`, `invalidFilter` and `sensitive` refusals.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::scim::*;

async fn fixture(label: &str, settings: Value) -> Option<(Scim, testing::TestDb, Vec<String>)> {
    let (scim, db) = setup_with(label, settings).await?;
    let mut ids = Vec::new();
    for body in [
        json!({
            "userName": "alice",
            "title": "Engineer",
            "userType": "Employee",
            "name": { "givenName": "Alice", "familyName": "Zephyr" },
            "emails": [
                { "value": "alice@example.com", "type": "work", "primary": true },
                { "value": "alice@home.example", "type": "home" }
            ],
            ENTERPRISE: { "employeeNumber": "100", "department": "R&D" }
        }),
        json!({
            "userName": "Bob",
            "title": "Manager",
            "userType": "Contractor",
            "name": { "givenName": "Bob", "familyName": "Young" },
            "emails": [
                { "value": "bob@home.example", "type": "work" },
                { "value": "bob@example.com", "type": "home" }
            ]
        }),
        json!({
            "userName": "carol",
            "userType": "Employee",
            "active": false,
            "emails": [{ "value": "carol@example.com", "type": "work" }]
        }),
    ] {
        let mut body = body;
        body["schemas"] = if body.get(ENTERPRISE).is_some() {
            json!([USER_SCHEMA, ENTERPRISE])
        } else {
            json!([USER_SCHEMA])
        };
        ids.push(
            scim.create_user(body).await["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    Some((scim, db, ids))
}

macro_rules! scim_fixture {
    ($label:expr) => {
        scim_fixture!($label, json!({}))
    };
    ($label:expr, $settings:expr) => {
        match fixture($label, $settings).await {
            Some(fixture) => fixture,
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

/// Users matching `filter` (the owner excluded), sorted by userName.
async fn matching(scim: &Scim, filter: &str) -> Vec<String> {
    let resp = scim
        .get(&format!("/Users?sortBy=userName&filter={}", enc(filter)))
        .await;
    assert_eq!(resp.status, 200, "{filter}: {}", resp.text);
    resp.body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userName"].as_str().unwrap().to_string())
        .filter(|name| name != "owner@example.com")
        .collect()
}

// req: rfc7644-3.4.2.2-a, rfc7644-3.4.2.2-b, rfc7644-3.4.2.2-e, rfc7644-3.4.2.2-f, rfc7644-3.4.2.2-d
// req: rfc7644-3.4.2.2-i, rfc7643-7-f, rfc7643-3-f
#[tokio::test(flavor = "multi_thread")]
async fn filters_select_exactly_the_matching_users() {
    let (scim, db, ids) = scim_fixture!("scim_filters");
    let config = scim.get("/ServiceProviderConfig").await.body;
    assert_eq!(config["filter"]["supported"], true);
    let cases: &[(&str, &[&str])] = &[
        (r#"userName eq "ALICE""#, &["alice"]),
        (r#"userName ne "alice""#, &["Bob", "carol"]),
        (r#"name.familyName co "ou""#, &["Bob"]),
        (r#"userName sw "b""#, &["Bob"]),
        (r#"userName ew "OL""#, &["carol"]),
        ("title pr", &["alice", "Bob"]),
        (r#"title gt "F""#, &["Bob"]),
        (r#"title ge "Engineer""#, &["alice", "Bob"]),
        (r#"title lt "F""#, &["alice"]),
        (r#"title le "Engineer""#, &["alice"]),
        ("active eq false", &["carol"]),
        (
            r#"userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")"#,
            &["alice", "carol"],
        ),
        (
            r#"userType eq "Employee" and not (active eq false)"#,
            &["alice"],
        ),
        (
            r#"emails[type eq "work" and value co "@example.com"]"#,
            &["alice", "carol"],
        ),
        (
            r#"emails[type eq "work" and value co "home.example"]"#,
            &["Bob"],
        ),
        (
            r#"emails.type eq "home" and emails.value co "bob@example""#,
            &["Bob"],
        ),
        (
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "r&d""#,
            &["alice"],
        ),
        (
            r#"urn:ietf:params:scim:schemas:core:2.0:User:name.givenName sw "B""#,
            &["Bob"],
        ),
        (
            r#"meta.resourceType eq "User" and userName eq "carol""#,
            &["carol"],
        ),
        (r#"meta.resourceType eq "user""#, &[]),
    ];
    for (filter, expected) in cases {
        assert_eq!(&matching(&scim, filter).await, expected, "{filter}");
    }
    // Common attributes filter on every resource; id is case-exact.
    let id = &ids[0];
    assert_eq!(matching(&scim, &format!("id eq \"{id}\"")).await, ["alice"]);
    assert!(matching(&scim, &format!("id eq \"{}\"", id.to_uppercase()))
        .await
        .is_empty());
    let created = scim.get(&format!("/Users/{id}")).await.body["meta"]["created"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        matching(
            &scim,
            &format!("meta.created ge \"{created}\" and userName eq \"alice\"")
        )
        .await,
        ["alice"]
    );
    db.cleanup().await;
}

// req: rfc7644-3.4.2.2-h, rfc7644-3.4.2.2-c, rfc7644-3.4.2-f
#[tokio::test(flavor = "multi_thread")]
async fn bad_filters_are_invalid_filter_and_no_match_is_an_empty_list() {
    let (scim, db, _) = scim_fixture!("scim_bad_filters");
    for filter in [
        r#"userName xx "a""#,
        r#"userName eq"#,
        r#"(userName pr"#,
        r#"active gt true"#,
        r#"x509Certificates.value lt "MII""#,
        r#"name eq "x""#,
        r#"emails[type eq "work""#,
    ] {
        scim.get(&format!("/Users?filter={}", enc(filter)))
            .await
            .assert_error(400, Some("invalidFilter"));
    }
    let resp = scim
        .get(&format!("/Users?filter={}", enc(r#"userName eq "nobody""#)))
        .await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body["schemas"], json!([LIST_RESPONSE]));
    assert_eq!(resp.body["totalResults"], 0);
    assert_eq!(resp.body["Resources"], json!([]));
    db.cleanup().await;
}

// req: rfc7644-3.4.2-b, rfc7644-3.4.2-c, rfc7644-3.4.2-d, rfc7644-3.4.2-e, rfc7644-3.4.2.4-a, rfc7644-3.4.2.4-b, rfc7644-3.4.2.4-c
// req: rfc7644-3.4.2-a
#[tokio::test(flavor = "multi_thread")]
async fn lists_page_with_start_index_and_count() {
    let (scim, db, _) = scim_fixture!("scim_paging", json!({ "scim": { "maxResults": 3 } }));
    let resp = scim.get("/Users?sortBy=userName").await;
    assert_eq!(resp.body["schemas"], json!([LIST_RESPONSE]));
    assert_eq!(resp.body["totalResults"], 4);
    assert_eq!(resp.body["itemsPerPage"], 3, "capped at maxResults");
    assert_eq!(resp.body["startIndex"], 1);
    let page = scim
        .get("/Users?sortBy=userName&startIndex=2&count=2&utm_campaign=x")
        .await;
    assert_eq!(page.body["totalResults"], 4);
    assert_eq!(page.body["startIndex"], 2);
    assert_eq!(page.body["itemsPerPage"], 2);
    let names: Vec<&str> = page.body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userName"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Bob", "carol"]);
    let zero = scim.get("/Users?startIndex=0&count=1").await;
    assert_eq!(zero.body["startIndex"], 1);
    assert_eq!(zero.body["itemsPerPage"], 1);
    let none = scim.get("/Users?count=-3").await;
    assert_eq!(none.body["totalResults"], 4);
    assert_eq!(none.body["itemsPerPage"], 0);
    assert_eq!(none.body["Resources"], json!([]));
    let past = scim.get("/Users?startIndex=10").await;
    assert_eq!(past.body["totalResults"], 4);
    assert_eq!(past.body["Resources"], json!([]));
    db.cleanup().await;
}

// req: rfc7644-3.4.2.3-a, rfc7644-3.4.2.3-b, rfc7644-3.4.2.3-c, rfc7644-3.4.2.3-d
#[tokio::test(flavor = "multi_thread")]
async fn sorting_orders_by_sort_by_and_sort_order() {
    let (scim, db, _) = scim_fixture!("scim_sorting");
    let config = scim.get("/ServiceProviderConfig").await.body;
    assert_eq!(config["sort"]["supported"], true);
    let names = |resp: &Resp| -> Vec<String> {
        resp.body["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["userName"].as_str().unwrap().to_string())
            .collect()
    };
    // userName is case-insensitive: alice < Bob < carol < owner@...
    let resp = scim.get("/Users?sortBy=userName").await;
    assert_eq!(names(&resp), ["alice", "Bob", "carol", "owner@example.com"]);
    let resp = scim
        .get("/Users?sortBy=userName&sortOrder=descending")
        .await;
    assert_eq!(names(&resp), ["owner@example.com", "carol", "Bob", "alice"]);
    // Resources without the attribute sort last ascending, first descending.
    let resp = scim.get("/Users?sortBy=title").await;
    let ordered = names(&resp);
    assert_eq!(&ordered[..2], ["alice", "Bob"]);
    let resp = scim.get("/Users?sortBy=title&sortOrder=descending").await;
    assert_eq!(&names(&resp)[2..], ["Bob", "alice"]);
    // Multi-valued: by the primary value.
    let resp = scim.get("/Users?sortBy=emails&filter=userType%20pr").await;
    assert_eq!(names(&resp), ["alice", "Bob", "carol"]);
    // Case-exact attributes sort case-sensitively (externalId).
    for (id, external) in [("alice", "b"), ("Bob", "A")] {
        let resp = scim
            .get(&format!(
                "/Users?filter={}",
                enc(&format!("userName eq \"{id}\""))
            ))
            .await;
        let user_id = resp.body["Resources"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        scim.patch(
            &format!("/Users/{user_id}"),
            json!([{ "op": "add", "path": "externalId", "value": external }]),
        )
        .await;
    }
    let resp = scim
        .get("/Users?sortBy=externalId&filter=externalId%20pr")
        .await;
    assert_eq!(names(&resp), ["Bob", "alice"], "\"A\" < \"b\" case-exactly");
    db.cleanup().await;
}

// req: rfc7644-3.4.2.5-a, rfc7644-3.4.2.5-b, rfc7644-3.9-a, rfc7644-3.9-b, rfc7643-3.1-c
#[tokio::test(flavor = "multi_thread")]
async fn attributes_and_excluded_attributes_shape_every_response() {
    let (scim, db, ids) = scim_fixture!("scim_projection");
    let id = &ids[0];
    let resp = scim
        .get(&format!(
            "/Users/{id}?attributes=userName,name.familyName,emails.value"
        ))
        .await;
    let user = &resp.body;
    assert_eq!(user["id"], id.as_str());
    assert_eq!(user["userName"], "alice");
    assert_eq!(user["name"], json!({ "familyName": "Zephyr" }));
    assert_eq!(
        user["emails"],
        json!([{ "value": "alice@example.com" }, { "value": "alice@home.example" }])
    );
    assert!(user.get("title").is_none() && user.get("meta").is_none());
    assert!(user["schemas"].is_array());

    let resp = scim
        .get(&format!(
            "/Users/{id}?excludedAttributes=emails,id,meta,{ENTERPRISE}"
        ))
        .await;
    let user = &resp.body;
    assert_eq!(user["id"], id.as_str(), "id is always returned");
    assert!(user.get("emails").is_none() && user.get("meta").is_none());
    assert!(user.get(ENTERPRISE).is_none());
    assert_eq!(user["title"], "Engineer");

    // On lists, and on writes.
    let list = scim
        .get("/Users?attributes=userName&count=1&sortBy=userName")
        .await;
    assert_eq!(
        list.body["Resources"][0]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["id", "schemas", "userName"]
    );
    let resp = send(
        scim.http
            .post(scim.url("/Users?attributes=userName"))
            .json(&json!({ "schemas": [USER_SCHEMA], "userName": "dora", "emails": [{ "value": "dora@example.com" }] })),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert!(resp.body.get("emails").is_none());
    assert_eq!(resp.body["userName"], "dora");
    db.cleanup().await;
}

// req: rfc7644-3.4.3-a, rfc7644-3.4.3-b
#[tokio::test(flavor = "multi_thread")]
async fn post_search_is_a_query_and_needs_its_schema() {
    let (scim, db, _) = scim_fixture!("scim_search");
    let resp = scim
        .post(
            "/Users/.search",
            json!({
                "schemas": [SEARCH_REQUEST],
                "attributes": ["userName"],
                "filter": "userName sw \"a\" or userName sw \"b\"",
                "sortBy": "userName",
                "sortOrder": "descending",
                "startIndex": 1,
                "count": 10
            }),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["schemas"], json!([LIST_RESPONSE]));
    let names: Vec<&str> = resp.body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["userName"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Bob", "alice"]);
    assert!(resp.body["Resources"][0].get("emails").is_none());
    scim.post("/Users/.search", json!({ "filter": "userName pr" }))
        .await
        .assert_error(400, Some("invalidSyntax"));
    // Password filters are fine in a body, not in a URL.
    let resp = scim
        .post(
            "/Users/.search",
            json!({ "schemas": [SEARCH_REQUEST], "filter": "password eq \"x\"" }),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["totalResults"], 0);
    db.cleanup().await;
}

// req: rfc7644-3.12-d, rfc7644-7.5.2-a
#[tokio::test(flavor = "multi_thread")]
async fn a_password_filter_in_a_url_is_refused_as_sensitive() {
    let (scim, db, _) = scim_fixture!("scim_sensitive");
    for filter in [r#"password eq "hunter2""#, r#"userName pr and password pr"#] {
        scim.get(&format!("/Users?filter={}", enc(filter)))
            .await
            .assert_error(403, Some("sensitive"));
    }
    db.cleanup().await;
}

// req: rfc7644-3.4.2.1-a, rfc7644-3.4.2.1-c, rfc7644-3.4.2.1-d, rfc7643-3.1-e
#[tokio::test(flavor = "multi_thread")]
async fn a_root_query_spans_users_and_groups() {
    let (scim, db, ids) = scim_fixture!("scim_root");
    let group = scim.group("alpha", &[&ids[0]]).await;
    let resp = scim.get("").await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["totalResults"], 5);
    let all = Scim::ids(&resp.body);
    let mut unique = all.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        all.len(),
        "ids are unique across resource types"
    );
    // displayName is a Group attribute, userName a User one: each type
    // without it simply does not match.
    let resp = scim
        .get(&format!(
            "?filter={}",
            enc(r#"displayName sw "al" or userName eq "alice""#)
        ))
        .await;
    let mut found = Scim::ids(&resp.body);
    found.sort();
    let mut expected = vec![ids[0].clone(), group["id"].as_str().unwrap().to_string()];
    expected.sort();
    assert_eq!(found, expected);
    let resp = scim
        .post(
            "/.search",
            json!({ "schemas": [SEARCH_REQUEST], "filter": "meta.resourceType eq \"Group\"" }),
        )
        .await;
    assert_eq!(Scim::ids(&resp.body), [group["id"].as_str().unwrap()]);
    db.cleanup().await;
}

// req: rfc7644-3.4.2.1-b
#[tokio::test(flavor = "multi_thread")]
async fn a_query_matching_too_much_is_too_many() {
    let (scim, db, _) = scim_fixture!(
        "scim_too_many",
        json!({ "scim": { "maxFilterResults": 2 } })
    );
    scim.get(&format!("/Users?filter={}", enc("userName pr")))
        .await
        .assert_error(400, Some("tooMany"));
    scim.get("").await.assert_error(400, Some("tooMany"));
    // A narrower filter is fine, and so is plain paging through the list.
    let resp = scim
        .get(&format!("/Users?filter={}", enc(r#"userName eq "alice""#)))
        .await;
    assert_eq!(resp.status, 200);
    let resp = scim.get("/Users?count=1").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body["totalResults"], 4);
    db.cleanup().await;
}
