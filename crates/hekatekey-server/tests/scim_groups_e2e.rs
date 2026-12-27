//! SCIM Groups over HTTP: hekatekey groups of the organization, whose
//! members are the organization's Users. Create, rename, member changes by
//! PUT and PATCH (Entra ID and Okta request shapes), delete, uniqueness,
//! and the effect on each User's `groups`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use hekatekey_server::testing::Stored as _;
use serde_json::json;
use testing::scim::*;

macro_rules! scim_setup {
    ($label:expr) => {
        match setup($label).await {
            Some(pair) => pair,
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn member_ids(group: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = group["members"]
        .as_array()
        .map(|members| {
            members
                .iter()
                .filter_map(|m| m["value"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

fn sorted(ids: &[&str]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn a_patch_names_so_many_attributes_and_any_number_of_members() {
    let (scim, db) = scim_setup!("scim_patch_limit");
    let (ann, bob) = (scim.user("ann").await, scim.user("bob").await);
    let group = json!({
        "schemas": [GROUP_SCHEMA],
        "displayName": "Guides",
        "members": [{ "value": ann["id"] }, { "value": bob["id"] }],
    });
    let created = scim.post("/Groups", group).await;
    let path = format!("/Groups/{}", created.body["id"].as_str().unwrap());
    let one = |id: usize| json!({ "op": "remove", "path": format!("members[value eq \"{id}\"]") });
    let many: Vec<serde_json::Value> = (0..300).map(one).collect();
    scim.patch(&path, json!(many)).await.assert_error(413, None);

    let mut listed: Vec<serde_json::Value> = (0..300)
        .map(|id| json!({ "value": id.to_string() }))
        .collect();
    listed.push(json!({ "value": ann["id"] }));
    let all = json!([{ "op": "remove", "path": "members", "value": listed }]);
    let patched = scim.patch(&path, all).await;
    assert_eq!(patched.status, 200, "{}", patched.body);
    assert_eq!(member_ids(&patched.body), [bob["id"].as_str().unwrap()]);
    db.cleanup().await;
}

// req: rfc7643-4.2-a, rfc7643-3.1-e, rfc7644-3.3-c, rfc7644-3.3.1-a
#[tokio::test(flavor = "multi_thread")]
async fn groups_are_created_with_members_and_need_a_display_name() {
    let (scim, db) = scim_setup!("scim_groups");
    let a = scim.user("ann").await;
    let b = scim.user("bob").await;
    let (a, b) = (a["id"].as_str().unwrap(), b["id"].as_str().unwrap());
    let resp = scim
        .post(
            "/Groups",
            json!({
                "schemas": [GROUP_SCHEMA],
                "displayName": "Tour Guides",
                "externalId": "g-ext",
                "members": [{ "value": a, "type": "User" }, { "value": b }]
            }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    let group = &resp.body;
    assert_eq!(group["schemas"], json!([GROUP_SCHEMA]));
    assert_eq!(group["displayName"], "Tour Guides");
    assert_eq!(group["externalId"], "g-ext");
    assert_eq!(group["meta"]["resourceType"], "Group");
    assert_eq!(member_ids(group), sorted(&[a, b]));
    for member in group["members"].as_array().unwrap() {
        assert_eq!(member["type"], "User");
        let reference = member["$ref"].as_str().unwrap();
        assert_eq!(send(scim.http.get(reference)).await.status, 200);
    }
    // Group and User ids never collide.
    assert_ne!(group["id"], a);
    assert_ne!(group["id"], b);

    scim.post(
        "/Groups",
        json!({ "schemas": [GROUP_SCHEMA], "members": [] }),
    )
    .await
    .assert_error(400, Some("invalidValue"));
    scim.post(
        "/Groups",
        json!({ "schemas": [GROUP_SCHEMA], "displayName": "tour guides" }),
    )
    .await
    .assert_error(409, Some("uniqueness"));
    // Only this organization's Users can be members, and no nested groups.
    let stranger = uuid::Uuid::now_v7().to_string();
    scim.post(
        "/Groups",
        json!({ "schemas": [GROUP_SCHEMA], "displayName": "X", "members": [{ "value": stranger }] }),
    )
    .await
    .assert_error(400, Some("invalidValue"));
    let id = group["id"].as_str().unwrap();
    scim.post(
        "/Groups",
        json!({ "schemas": [GROUP_SCHEMA], "displayName": "Y", "members": [{ "value": id, "type": "Group" }] }),
    )
    .await
    .assert_error(400, Some("invalidValue"));
    db.cleanup().await;
}

// req: rfc7643-7-j
#[tokio::test(flavor = "multi_thread")]
async fn members_change_by_put_and_patch_and_show_on_the_users() {
    let (scim, db) = scim_setup!("scim_group_members");
    let ids: Vec<String> = {
        let mut ids = Vec::new();
        for name in ["cat", "dan", "eve"] {
            ids.push(scim.user(name).await["id"].as_str().unwrap().to_string());
        }
        ids
    };
    let (c, d, e) = (ids[0].as_str(), ids[1].as_str(), ids[2].as_str());
    let group = scim.group("Ops", &[c]).await;
    let path = format!("/Groups/{}", group["id"].as_str().unwrap());

    // RFC 7644 §3.5.2.1 add.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "add", "path": "members", "value": [{ "value": d }, { "value": c }] }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(member_ids(&resp.body), sorted(&[c, d]));
    // Remove by value filter.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "remove", "path": format!("members[value eq \"{c}\"]") }]),
        )
        .await;
    assert_eq!(member_ids(&resp.body), sorted(&[d]), "{}", resp.text);
    // A member's value is immutable.
    scim.patch(
        &path,
        json!([{ "op": "replace", "path": format!("members[value eq \"{d}\"].value"), "value": e }]),
    )
    .await
    .assert_error(400, Some("mutability"));
    // PUT replaces the set and renames.
    let resp = scim
        .put(
            &path,
            json!({ "schemas": [GROUP_SCHEMA], "displayName": "Operations", "members": [{ "value": e }] }),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["displayName"], "Operations");
    assert_eq!(member_ids(&resp.body), sorted(&[e]));
    let eve = scim.get(&format!("/Users/{e}")).await.body;
    assert_eq!(eve["groups"][0]["display"], "Operations");
    let dan = scim.get(&format!("/Users/{d}")).await.body;
    assert!(dan.get("groups").is_none(), "{dan}");
    // Removing all members.
    let resp = scim
        .patch(&path, json!([{ "op": "remove", "path": "members" }]))
        .await;
    assert!(resp.body.get("members").is_none(), "{}", resp.text);

    // Deleting a User takes them out of the organization's groups.
    scim.patch(
        &path,
        json!([{ "op": "add", "path": "members", "value": [{ "value": c }] }]),
    )
    .await;
    assert_eq!(scim.delete(&format!("/Users/{c}")).await.status, 204);
    assert!(scim.get(&path).await.body.get("members").is_none());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn entra_id_style_group_requests() {
    let (scim, db) = scim_setup!("scim_group_entra");
    let a = scim.user("fay").await["id"].as_str().unwrap().to_string();
    let b = scim.user("gus").await["id"].as_str().unwrap().to_string();
    let group = scim.group("Sales", &[]).await;
    let id = group["id"].as_str().unwrap();
    let path = format!("/Groups/{id}");
    // Entra ID checks membership with a filter and excluded members.
    let resp = scim
        .get(&format!(
            "/Groups?excludedAttributes=members&filter={}",
            enc("displayName eq \"Sales\"")
        ))
        .await;
    assert_eq!(Scim::ids(&resp.body), [id]);
    assert!(resp.body["Resources"][0].get("members").is_none());
    // Capitalized ops, member adds without a type.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "Add", "path": "members", "value": [{ "value": a }, { "value": b }] }]),
        )
        .await;
    assert_eq!(member_ids(&resp.body), sorted(&[&a, &b]), "{}", resp.text);
    let resp = scim
        .get(&format!(
            "/Groups?filter={}&excludedAttributes=members",
            enc(&format!("id eq \"{id}\" and members[value eq \"{a}\"]"))
        ))
        .await;
    assert_eq!(resp.body["totalResults"], 1, "{}", resp.text);
    // Remove with a value list: only those.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "Remove", "path": "members", "value": [{ "value": a }] }]),
        )
        .await;
    assert_eq!(member_ids(&resp.body), sorted(&[&b]), "{}", resp.text);
    // Rename with a path-less replace.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "Replace", "value": { "displayName": "Sales EMEA" } }]),
        )
        .await;
    assert_eq!(resp.body["displayName"], "Sales EMEA", "{}", resp.text);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn okta_style_group_requests() {
    let (scim, db) = scim_setup!("scim_group_okta");
    let a = scim.user("hal").await["id"].as_str().unwrap().to_string();
    let b = scim.user("ida").await["id"].as_str().unwrap().to_string();
    let group = scim.group("Engineering", &[&a]).await;
    let id = group["id"].as_str().unwrap();
    let path = format!("/Groups/{id}");
    // Okta renames with the id inside the value.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "replace", "value": { "id": id, "displayName": "Engineering Team" } }]),
        )
        .await;
    assert_eq!(
        resp.body["displayName"], "Engineering Team",
        "{}",
        resp.text
    );
    // Okta adds and removes members with a display, in one request.
    let resp = scim
        .patch(
            &path,
            json!([
                { "op": "remove", "path": format!("members[value eq \"{a}\"]") },
                { "op": "add", "path": "members", "value": [{ "value": b, "display": "ida@example.com" }] }
            ]),
        )
        .await;
    assert_eq!(member_ids(&resp.body), sorted(&[&b]), "{}", resp.text);
    // Okta pages groups with startIndex/count.
    let resp = scim.get("/Groups?startIndex=1&count=100").await;
    assert_eq!(resp.body["totalResults"], 1);
    // Okta deletes groups.
    assert_eq!(scim.delete(&path).await.status, 204);
    scim.get(&path).await.assert_error(404, None);
    let hal = scim.get(&format!("/Users/{a}")).await;
    assert_eq!(hal.status, 200, "users survive their group");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_created_outside_scim_are_visible_and_sub_groups_protect_their_parent() {
    let (scim, db) = scim_setup!("scim_group_native");
    let org = uuid::Uuid::parse_str(&scim.org).unwrap();
    let groups = db.storage().groups;
    let parent = groups.create_group(org, "Engineering", None).await;
    let parent = parent.unwrap().group_id;
    let child = groups.create_group(org, "Backend", Some(parent)).await;
    let child = child.unwrap().group_id;
    let list = scim.get("/Groups?sortBy=displayName").await;
    assert_eq!(
        Scim::ids(&list.body),
        [child.to_string(), parent.to_string()]
    );
    let resp = scim.get(&format!("/Groups/{parent}")).await;
    assert_eq!(
        resp.body["meta"]["created"],
        resp.body["meta"]["lastModified"]
    );
    // SCIM cannot delete a group whose sub-groups it cannot see.
    scim.delete(&format!("/Groups/{parent}"))
        .await
        .assert_error(409, None);
    // But it can manage its members and delete the leaf.
    let user = scim.user("jon").await;
    let resp = scim
        .patch(
            &format!("/Groups/{child}"),
            json!([{ "op": "add", "path": "members", "value": [{ "value": user["id"] }] }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(scim.delete(&format!("/Groups/{child}")).await.status, 204);
    assert_eq!(scim.delete(&format!("/Groups/{parent}")).await.status, 204);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_group_membership_is_protected_and_list_etags_match_single_get() {
    let (scim, db) = scim_setup!("scim_group_owner_bounds");
    let org = uuid::Uuid::parse_str(&scim.org).unwrap();
    let owner_id = uuid::Uuid::parse_str(&scim.owner_id).unwrap();
    let member = scim.user("kim").await;
    let member_id = member["id"].as_str().unwrap();

    // SCIM token (Admin authority) cannot create a group containing an owner.
    scim.post(
        "/Groups",
        json!({
            "schemas": [GROUP_SCHEMA],
            "displayName": "Founders",
            "members": [{ "value": scim.owner_id }],
        }),
    )
    .await
    .assert_error(403, None);

    // Create a group containing the owner via the native store.
    let groups = db.storage().groups;
    let founders = groups.create_group(org, "Founders", None).await.unwrap();
    groups
        .add_group_member(org, founders.group_id, owner_id)
        .await
        .unwrap();
    let path = format!("/Groups/{}", founders.group_id);

    // Lazy list ETag matches single GET, and filtering on meta.version works.
    let single = scim.get(&path).await;
    assert_eq!(single.status, 200, "{}", single.text);
    let version = single.body["meta"]["version"].as_str().unwrap().to_string();
    let list = scim.get("/Groups").await;
    assert_eq!(list.status, 200, "{}", list.text);
    assert_eq!(list.body["Resources"][0]["meta"]["version"], version);
    let escaped_version = serde_json::to_string(&version).unwrap();
    let by_version = scim
        .get(&format!(
            "/Groups?filter={}",
            enc(&format!("meta.version eq {escaped_version}"))
        ))
        .await;
    assert_eq!(by_version.body["totalResults"], 1, "{}", by_version.text);

    // Oversized filters via POST /.search are rejected with 400 invalidFilter.
    let huge_filter = format!(r#"displayName eq "{}""#, "x".repeat(20_000));
    scim.post(
        "/Groups/.search",
        json!({ "schemas": [SEARCH_REQUEST], "filter": huge_filter }),
    )
    .await
    .assert_error(400, Some("invalidFilter"));

    // SCIM token may add/remove regular members and rename while keeping the owner untouched.
    let added = scim
        .patch(
            &path,
            json!([
                { "op": "replace", "path": "displayName", "value": "Founders & Staff" },
                { "op": "add", "path": "members", "value": [{ "value": member_id }] }
            ]),
        )
        .await;
    assert_eq!(added.status, 200, "{}", added.text);
    assert_eq!(
        member_ids(&added.body),
        sorted(&[scim.owner_id.as_str(), member_id])
    );

    // SCIM token cannot remove the owner via PATCH or PUT, nor delete the group.
    scim.patch(
        &path,
        json!([{ "op": "remove", "path": format!("members[value eq \"{}\"]", scim.owner_id) }]),
    )
    .await
    .assert_error(403, None);
    scim.put(
        &path,
        json!({
            "schemas": [GROUP_SCHEMA],
            "displayName": "Founders & Staff",
            "members": [{ "value": member_id }],
        }),
    )
    .await
    .assert_error(403, None);
    scim.delete(&path).await.assert_error(403, None);

    // Empty group: SCIM token cannot add the owner to it via PATCH either.
    let other = scim.group("General", &[member_id]).await;
    let other_path = format!("/Groups/{}", other["id"].as_str().unwrap());
    scim.patch(
        &other_path,
        json!([{ "op": "add", "path": "members", "value": [{ "value": scim.owner_id }] }]),
    )
    .await
    .assert_error(403, None);

    db.cleanup().await;
}
