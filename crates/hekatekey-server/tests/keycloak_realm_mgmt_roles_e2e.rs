//! End-to-end verification of granular `realm-management` least-privilege roles:
//! `create-client`, `view-organizations`, `manage-organizations`,
//! `query-organizations`, `query-groups`, and `impersonation`.
//!
//! Covers both positive least-privilege flows and negative privilege-escalation
//! attempts, including non-elevating impersonation sessions and audit trails.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::BTreeSet;

use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hekatekey_identity::keycloak_admin_roles::AdminRole;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_server::testing::scim::{send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};
use reqwest::header::{ACCEPT, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use reqwest::redirect::Policy;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SECRET: &str = "robot-secret-0123456789abcdef0123456789ab";

macro_rules! setup {
    ($label:expr) => {
        match isolated_pool($label).await {
            Some((pool, db)) => (spawn(&pool, settings()).await, db, pool),
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn settings() -> Value {
    json!({
        "keycloakAdmin": { "passwordGrant": true },
        "scopeCatalog": ["reports:read", "reports:write", "realm-admin"]
    })
}

fn bearer(token: &str) -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    Client::builder().default_headers(headers).build().unwrap()
}

struct Api<'a> {
    app: &'a App,
    http: Client,
    realm: &'a str,
}

impl Api<'_> {
    fn url(&self, path: &str) -> String {
        self.app.url(&format!("/admin/realms/{}{path}", self.realm))
    }

    async fn get(&self, path: &str) -> Resp {
        send(self.http.get(self.url(path))).await
    }

    async fn post(&self, path: &str, body: Value) -> Resp {
        send(self.http.post(self.url(path)).json(&body)).await
    }

    async fn put(&self, path: &str, body: Value) -> Resp {
        send(self.http.put(self.url(path)).json(&body)).await
    }

    async fn delete(&self, path: &str) -> Resp {
        send(self.http.delete(self.url(path))).await
    }

    async fn create(&self, path: &str, body: Value) -> String {
        let made = self.post(path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        id_of(&made)
    }

    async fn robot(&self, name: &str) -> (String, Value) {
        let id = self
            .create(
                "/clients",
                json!({
                    "clientId": name,
                    "secret": SECRET,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true
                }),
            )
            .await;
        let user = self
            .get(&format!("/clients/{id}/service-account-user"))
            .await;
        assert_eq!(user.status, 200, "{}", user.text);
        (id, user.body)
    }

    async fn client_id(&self, name: &str) -> String {
        let found = self.get(&format!("/clients?clientId={name}")).await;
        found.body[0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {}", found.text))
            .to_string()
    }

    async fn admin_role(&self, name: &str) -> Value {
        let id = self.client_id("realm-management").await;
        let role = self.get(&format!("/clients/{id}/roles/{name}")).await;
        assert_eq!(role.status, 200, "{name}: {}", role.text);
        role.body
    }

    async fn grant(&self, user: &str, roles: &[&str]) -> Resp {
        let client = self.client_id("realm-management").await;
        let mut body = Vec::new();
        for role in roles {
            body.push(self.admin_role(role).await);
        }
        self.post(
            &format!("/users/{user}/role-mappings/clients/{client}"),
            json!(body),
        )
        .await
    }

    async fn signed_in(&self, name: &str, roles: &[&str]) -> (Api<'_>, String) {
        let (_, user) = self.robot(name).await;
        let id = user["id"].as_str().unwrap().to_string();
        if !roles.is_empty() {
            let granted = self.grant(&id, roles).await;
            assert_eq!(granted.status, 204, "{}", granted.text);
        }
        let tok = token(self.app, self.realm, name).await;
        assert_eq!(tok.status, 200, "{}", tok.text);
        let http = bearer(tok.body["access_token"].as_str().unwrap());
        (
            Api {
                app: self.app,
                http,
                realm: self.realm,
            },
            id,
        )
    }
}

fn id_of(made: &Resp) -> String {
    let location = made.header("location").expect("Location header");
    location.rsplit('/').next().unwrap().to_string()
}

async fn token(app: &App, realm: &str, client: &str) -> Resp {
    send(
        Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth(client, Some(SECRET))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await
}

async fn realm_with_operator(app: &App, realm: &str) -> (Client, String) {
    let op_email = format!("op-{realm}@example.test");
    let (op, me) = signup(app, &op_email, &format!("Org {realm}")).await;
    let op_id = me["user"]["userId"].as_str().unwrap().to_string();
    app.state
        .storage()
        .admin
        .grant_platform_admin(op_id.parse().unwrap())
        .await
        .unwrap();
    let slug = send(
        op.put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": realm })),
    )
    .await;
    assert_eq!(slug.status, 200, "{}", slug.text);
    (op, op_id)
}

#[tokio::test]
async fn realm_management_lists_all_22_roles_and_composites() {
    let (app, _db, _pool) = setup!("rm_all_roles");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op,
        realm: "acme",
    };

    let rm_id = acme.client_id("realm-management").await;
    let roles = acme.get(&format!("/clients/{rm_id}/roles")).await;
    assert_eq!(roles.status, 200, "{}", roles.text);
    let actual: BTreeSet<String> = roles
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    let expected: BTreeSet<String> = AdminRole::ALL
        .iter()
        .map(|r| r.name().to_string())
        .collect();
    assert_eq!(actual.len(), 22);
    assert_eq!(actual, expected);

    // realm-admin composite includes all 21 other roles.
    let ra_composites = acme
        .get(&format!("/clients/{rm_id}/roles/realm-admin/composites"))
        .await;
    assert_eq!(ra_composites.status, 200, "{}", ra_composites.text);
    let ra_names: BTreeSet<String> = ra_composites
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ra_names.len(), 21);
    for required in [
        "create-client",
        "impersonation",
        "view-organizations",
        "manage-organizations",
        "query-organizations",
        "query-groups",
    ] {
        assert!(ra_names.contains(required), "missing composite {required}");
    }

    // view-organizations composite includes query-organizations.
    let vo_composites = acme
        .get(&format!(
            "/clients/{rm_id}/roles/view-organizations/composites"
        ))
        .await;
    assert_eq!(vo_composites.status, 200, "{}", vo_composites.text);
    let vo_names: Vec<&str> = vo_composites
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(vo_names, ["query-organizations"]);
}

#[tokio::test]
async fn create_client_least_privilege_and_anti_escalation() {
    let (app, _db, _pool) = setup!("rm_create_client");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op,
        realm: "acme",
    };

    let existing = acme
        .create(
            "/clients",
            json!({
                "clientId": "existing-app",
                "secret": SECRET,
                "redirectUris": ["https://existing.example.test/cb"]
            }),
        )
        .await;

    let (creator, creator_id) = acme.signed_in("client-creator", &["create-client"]).await;

    // Positive: create-client may create a plain OAuth client.
    let created_resp = creator
        .post(
            "/clients",
            json!({
                "clientId": "new-app",
                "secret": SECRET,
                "redirectUris": ["https://new.example.test/cb"]
            }),
        )
        .await;
    assert_eq!(created_resp.status, 201, "{}", created_resp.text);
    let new_id = id_of(&created_resp);

    // Negative: create-client cannot list, read, edit, delete, or fetch secrets.
    for (label, resp) in [
        ("list", creator.get("/clients").await),
        (
            "get existing",
            creator.get(&format!("/clients/{existing}")).await,
        ),
        ("get own", creator.get(&format!("/clients/{new_id}")).await),
        (
            "put existing",
            creator
                .put(
                    &format!("/clients/{existing}"),
                    json!({ "clientId": "existing-app", "name": "Hijacked" }),
                )
                .await,
        ),
        (
            "put own",
            creator
                .put(
                    &format!("/clients/{new_id}"),
                    json!({ "clientId": "new-app", "name": "Edited" }),
                )
                .await,
        ),
        (
            "delete existing",
            creator.delete(&format!("/clients/{existing}")).await,
        ),
        (
            "delete own",
            creator.delete(&format!("/clients/{new_id}")).await,
        ),
        (
            "secret existing",
            creator
                .get(&format!("/clients/{existing}/client-secret"))
                .await,
        ),
        (
            "secret own",
            creator
                .get(&format!("/clients/{new_id}/client-secret"))
                .await,
        ),
    ] {
        assert_eq!(resp.status, 403, "{label}: {}", resp.text);
    }

    // Negative: cannot enable Authorization Services without manage-authorization / manage-clients.
    let authz_attempt = creator
        .post(
            "/clients",
            json!({
                "clientId": "authz-escalation",
                "secret": SECRET,
                "serviceAccountsEnabled": true,
                "authorizationServicesEnabled": true,
                "standardFlowEnabled": false
            }),
        )
        .await;
    assert_eq!(authz_attempt.status, 403, "{}", authz_attempt.text);

    // Negative: cannot attach custom protocol mappers or restrict scopes without manage-realm.
    let mapper_attempt = creator
        .post(
            "/clients",
            json!({
                "clientId": "mapper-escalation",
                "secret": SECRET,
                "redirectUris": ["https://m.example.test/cb"],
                "protocolMappers": [{
                    "name": "forged-admin",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-hardcoded-claim-mapper",
                    "config": {
                        "claim.name": "department",
                        "claim.value": "engineering",
                        "jsonType.label": "String",
                        "access.token.claim": "true"
                    }
                }]
            }),
        )
        .await;
    assert_eq!(mapper_attempt.status, 403, "{}", mapper_attempt.text);

    let full_scope_attempt = creator
        .post(
            "/clients",
            json!({
                "clientId": "scope-escalation",
                "secret": SECRET,
                "redirectUris": ["https://s.example.test/cb"],
                "fullScopeAllowed": false
            }),
        )
        .await;
    assert_eq!(
        full_scope_attempt.status, 403,
        "{}",
        full_scope_attempt.text
    );

    // Negative: if default role contains a realm-management role the caller does not hold,
    // create-client cannot mint a service-account client that would inherit it.
    // Remove `default-roles-acme` from `creator` first so `creator` does not itself inherit
    // `view-users` when we add `view-users` to the default role.
    let default_role = acme.get("/roles/default-roles-acme").await;
    assert_eq!(default_role.status, 200, "{}", default_role.text);
    let drop_default = send(
        acme.http
            .delete(acme.url(&format!("/users/{creator_id}/role-mappings/realm")))
            .json(&json!([default_role.body])),
    )
    .await;
    assert_eq!(drop_default.status, 204, "{}", drop_default.text);

    let view_users = acme.admin_role("view-users").await;
    let add_default = acme
        .post("/roles/default-roles-acme/composites", json!([view_users]))
        .await;
    assert_eq!(add_default.status, 204, "{}", add_default.text);

    let sa_escalation = creator
        .post(
            "/clients",
            json!({
                "clientId": "sa-escalation",
                "secret": SECRET,
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(sa_escalation.status, 403, "{}", sa_escalation.text);
}

#[tokio::test]
async fn organizations_roles_least_privilege_and_anti_escalation() {
    let (app, _db, _pool) = setup!("rm_organizations");
    let (op, op_id) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op.clone(),
        realm: "acme",
    };

    // Second realm for cross-realm isolation check.
    let globex_created = send(
        op.post(app.url("/admin/realms"))
            .json(&json!({ "realm": "globex", "enabled": true })),
    )
    .await;
    assert_eq!(globex_created.status, 201, "{}", globex_created.text);
    let globex = Api {
        app: &app,
        http: op,
        realm: "globex",
    };
    let foreign_user = globex
        .create(
            "/users",
            json!({ "username": "outsider@globex.test", "email": "outsider@globex.test", "enabled": true }),
        )
        .await;

    // Seed two realm users: one plain member, one holding view-users.
    let plain_user = acme
        .create(
            "/users",
            json!({ "username": "alice@acme.test", "email": "alice@acme.test", "enabled": true }),
        )
        .await;
    let priv_user = acme
        .create(
            "/users",
            json!({ "username": "auditor@acme.test", "email": "auditor@acme.test", "enabled": true }),
        )
        .await;
    assert_eq!(acme.grant(&priv_user, &["view-users"]).await.status, 204);

    // Seed an organization containing the plain user and a second org containing the operator.
    let org_id = acme
        .create(
            "/organizations",
            json!({
                "name": "Engineering",
                "alias": "eng",
                "domains": [{ "name": "eng.acme.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(
        acme.post(
            &format!("/organizations/{org_id}/members"),
            json!(plain_user)
        )
        .await
        .status,
        201
    );

    let op_org_id = acme
        .create(
            "/organizations",
            json!({
                "name": "Operators",
                "alias": "ops",
                "domains": [{ "name": "ops.acme.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(
        acme.post(&format!("/organizations/{op_org_id}/members"), json!(op_id))
            .await
            .status,
        201
    );

    // 1. query-organizations alone: list/count return 200 empty/0; detail/members/mutations are 403.
    let (querier, _) = acme
        .signed_in("org-querier", &["query-organizations"])
        .await;
    let q_list = querier.get("/organizations").await;
    assert_eq!(q_list.status, 200, "{}", q_list.text);
    assert_eq!(q_list.body, json!([]));
    let q_count = querier.get("/organizations/count").await;
    assert_eq!(q_count.status, 200, "{}", q_count.text);
    assert_eq!(q_count.body, json!(0));
    for (label, resp) in [
        ("get org", querier.get(&format!("/organizations/{org_id}")).await),
        (
            "get members",
            querier
                .get(&format!("/organizations/{org_id}/members"))
                .await,
        ),
        (
            "member orgs",
            querier
                .get(&format!("/organizations/members/{plain_user}/organizations"))
                .await,
        ),
        (
            "create org",
            querier
                .post(
                    "/organizations",
                    json!({ "name": "Rogue", "alias": "rogue", "domains": [{ "name": "r.acme.test" }] }),
                )
                .await,
        ),
        (
            "delete org",
            querier.delete(&format!("/organizations/{org_id}")).await,
        ),
    ] {
        assert_eq!(resp.status, 403, "{label}: {}", resp.text);
    }

    // 2. view-organizations: reads succeed (and composite query-organizations works); mutations are 403.
    let (viewer, _) = acme.signed_in("org-viewer", &["view-organizations"]).await;
    let v_list = viewer.get("/organizations").await;
    assert_eq!(v_list.status, 200, "{}", v_list.text);
    assert_eq!(v_list.body.as_array().unwrap().len(), 2);
    assert_eq!(viewer.get("/organizations/count").await.body, json!(2));
    assert_eq!(
        viewer.get(&format!("/organizations/{org_id}")).await.status,
        200
    );
    assert_eq!(
        viewer
            .get(&format!("/organizations/{org_id}/members"))
            .await
            .status,
        200
    );
    assert_eq!(
        viewer
            .get(&format!("/organizations/{org_id}/members/count"))
            .await
            .body,
        json!(1)
    );
    assert_eq!(
        viewer
            .get(&format!("/organizations/{org_id}/members/{plain_user}"))
            .await
            .status,
        200
    );
    assert_eq!(
        viewer
            .get(&format!(
                "/organizations/members/{plain_user}/organizations"
            ))
            .await
            .status,
        200
    );
    assert_eq!(
        viewer
            .get(&format!("/organizations/{org_id}/identity-providers"))
            .await
            .status,
        200
    );
    for (label, resp) in [
        (
            "create",
            viewer
                .post(
                    "/organizations",
                    json!({ "name": "New", "alias": "new", "domains": [{ "name": "n.acme.test" }] }),
                )
                .await,
        ),
        (
            "update",
            viewer
                .put(
                    &format!("/organizations/{org_id}"),
                    json!({ "name": "Changed", "alias": "eng", "domains": [{ "name": "eng.acme.test" }] }),
                )
                .await,
        ),
        (
            "delete",
            viewer.delete(&format!("/organizations/{org_id}")).await,
        ),
        (
            "add member",
            viewer
                .post(&format!("/organizations/{org_id}/members"), json!(plain_user))
                .await,
        ),
    ] {
        assert_eq!(resp.status, 403, "{label}: {}", resp.text);
    }

    // 3. manage-organizations: CRUD + plain member link/unlink succeed; anti-escalation & cross-realm enforced.
    let (manager, _) = acme
        .signed_in("org-manager", &["manage-organizations"])
        .await;
    let managed_org = manager
        .create(
            "/organizations",
            json!({
                "name": "Partner",
                "alias": "partner",
                "domains": [{ "name": "partner.acme.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(
        manager
            .post(
                &format!("/organizations/{managed_org}/members"),
                json!(plain_user)
            )
            .await
            .status,
        201
    );
    assert_eq!(
        manager
            .delete(&format!(
                "/organizations/{managed_org}/members/{plain_user}"
            ))
            .await
            .status,
        204
    );
    assert_eq!(
        manager
            .put(
                &format!("/organizations/{managed_org}"),
                json!({
                    "name": "Partner Updated",
                    "alias": "partner",
                    "domains": [{ "name": "partner.acme.test", "verified": true }]
                }),
            )
            .await
            .status,
        204
    );

    // Anti-escalation: cannot link/unlink operator, cannot link higher-privileged user,
    // cannot delete an org containing an operator, cannot link cross-realm user, cannot touch /users.
    assert_eq!(
        manager
            .post(
                &format!("/organizations/{managed_org}/members"),
                json!(op_id)
            )
            .await
            .status,
        403
    );
    assert_eq!(
        manager
            .post(
                &format!("/organizations/{managed_org}/members"),
                json!(priv_user)
            )
            .await
            .status,
        403
    );
    assert_eq!(
        manager
            .delete(&format!("/organizations/{op_org_id}/members/{op_id}"))
            .await
            .status,
        403
    );
    assert_eq!(
        manager
            .delete(&format!("/organizations/{op_org_id}"))
            .await
            .status,
        403
    );
    assert_eq!(
        manager
            .post(
                &format!("/organizations/{managed_org}/members"),
                json!(foreign_user)
            )
            .await
            .status,
        404
    );
    assert_eq!(manager.get("/users").await.status, 403);
    assert_eq!(manager.get("/clients").await.status, 403);

    // Clean delete of its own org works.
    assert_eq!(
        manager
            .delete(&format!("/organizations/{managed_org}"))
            .await
            .status,
        204
    );
}

#[tokio::test]
async fn query_groups_least_privilege() {
    let (app, _db, _pool) = setup!("rm_query_groups");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op,
        realm: "acme",
    };

    let group_id = acme.create("/groups", json!({ "name": "staff" })).await;

    let (qg, _) = acme.signed_in("group-querier", &["query-groups"]).await;
    let list = qg.get("/groups").await;
    assert_eq!(list.status, 200, "{}", list.text);
    assert_eq!(list.body, json!([]));
    let count = qg.get("/groups/count").await;
    assert_eq!(count.status, 200, "{}", count.text);
    assert_eq!(count.body, json!({ "count": 0 }));

    // Detail, mutations, and users are refused.
    for (label, resp) in [
        ("get group", qg.get(&format!("/groups/{group_id}")).await),
        ("by path", qg.get("/group-by-path/staff").await),
        ("create", qg.post("/groups", json!({ "name": "x" })).await),
        (
            "update",
            qg.put(&format!("/groups/{group_id}"), json!({ "name": "y" }))
                .await,
        ),
        ("delete", qg.delete(&format!("/groups/{group_id}")).await),
        ("users", qg.get("/users").await),
    ] {
        assert_eq!(resp.status, 403, "{label}: {}", resp.text);
    }

    // view-users (composite includes query-groups) can read groups, still cannot mutate.
    let (vu, _) = acme.signed_in("user-viewer", &["view-users"]).await;
    let vu_list = vu.get("/groups").await;
    assert_eq!(vu_list.status, 200, "{}", vu_list.text);
    assert_eq!(vu_list.body.as_array().unwrap().len(), 1);
    assert_eq!(vu.get(&format!("/groups/{group_id}")).await.status, 200);
    assert_eq!(vu.post("/groups", json!({ "name": "z" })).await.status, 403);
}

#[tokio::test]
async fn impersonation_least_privilege_non_elevation_and_audit() {
    let (app, _db, _pool) = setup!("rm_impersonation");
    let (op, op_id) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op.clone(),
        realm: "acme",
    };

    // Second realm for cross-realm check.
    assert_eq!(
        send(
            op.post(app.url("/admin/realms"))
                .json(&json!({ "realm": "globex", "enabled": true }))
        )
        .await
        .status,
        201
    );
    let globex = Api {
        app: &app,
        http: op,
        realm: "globex",
    };
    let globex_user = globex
        .create(
            "/users",
            json!({ "username": "bob@globex.test", "email": "bob@globex.test", "enabled": true }),
        )
        .await;

    // Create target accounts in acme.
    let member_id = acme
        .create(
            "/users",
            json!({
                "username": "member@acme.test",
                "email": "member@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    let disabled_id = acme
        .create(
            "/users",
            json!({
                "username": "disabled@acme.test",
                "email": "disabled@acme.test",
                "enabled": false
            }),
        )
        .await;
    let elevated_id = acme
        .create(
            "/users",
            json!({
                "username": "elevated@acme.test",
                "email": "elevated@acme.test",
                "enabled": true
            }),
        )
        .await;
    assert_eq!(acme.grant(&elevated_id, &["view-users"]).await.status, 204);

    let (_, sa_user) = acme.robot("some-bot").await;
    let sa_id = sa_user["id"].as_str().unwrap().to_string();

    // 1. manage-users alone MUST NOT allow impersonation.
    let (user_mgr, _) = acme.signed_in("user-mgr", &["manage-users"]).await;
    let no_imp = user_mgr
        .post(&format!("/users/{member_id}/impersonation"), json!({}))
        .await;
    assert_eq!(no_imp.status, 403, "{}", no_imp.text);

    // 2. Caller with ONLY `impersonation`:
    let (impersonator, _) = acme.signed_in("impersonator", &["impersonation"]).await;

    // Negative: platform operator is ALWAYS refused (even by full operator or realm-admin!).
    assert_eq!(
        impersonator
            .post(&format!("/users/{op_id}/impersonation"), json!({}))
            .await
            .status,
        403
    );
    assert_eq!(
        acme.post(&format!("/users/{op_id}/impersonation"), json!({}))
            .await
            .status,
        403
    );
    let (ra, _) = acme.signed_in("realm-admin-bot", &["realm-admin"]).await;
    assert_eq!(
        ra.post(&format!("/users/{op_id}/impersonation"), json!({}))
            .await
            .status,
        403
    );

    // Negative: higher-privileged user (holds view-users), disabled user, service account, cross-realm user.
    assert_eq!(
        impersonator
            .post(&format!("/users/{elevated_id}/impersonation"), json!({}))
            .await
            .status,
        403
    );
    assert_eq!(
        impersonator
            .post(&format!("/users/{disabled_id}/impersonation"), json!({}))
            .await
            .status,
        400
    );
    assert_eq!(
        impersonator
            .post(&format!("/users/{sa_id}/impersonation"), json!({}))
            .await
            .status,
        400
    );
    assert_eq!(
        impersonator
            .post(&format!("/users/{globex_user}/impersonation"), json!({}))
            .await
            .status,
        404
    );

    // Positive: impersonating an ordinary active realm member succeeds with Set-Cookie + redirect.
    let imp_resp = impersonator
        .post(&format!("/users/{member_id}/impersonation"), json!({}))
        .await;
    assert_eq!(imp_resp.status, 200, "{}", imp_resp.text);
    assert_eq!(imp_resp.body["sameRealm"], json!(true));
    assert!(
        imp_resp.body["redirect"]
            .as_str()
            .unwrap()
            .ends_with("/realms/acme/account"),
        "{}",
        imp_resp.text
    );
    let set_cookie = imp_resp
        .headers
        .get(SET_COOKIE)
        .expect("impersonation must issue session Set-Cookie")
        .to_str()
        .unwrap();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Verify the minted session authenticates as the target member, NEVER elevates,
    // NEVER accesses Admin API, and NEVER performs direct-sign-in credential changes.
    let me = send(
        Client::new()
            .get(app.url("/auth/me"))
            .header(COOKIE, &cookie_pair),
    )
    .await;
    assert_eq!(me.status, 200, "{}", me.text);
    assert_eq!(me.body["user"]["userId"], json!(member_id));
    assert_eq!(me.body["organization"]["role"], json!("member"));

    // Even if the target is granted admin roles after impersonation, the impersonated session
    // must STILL be refused by the Admin API (and cannot chain impersonation).
    assert_eq!(acme.grant(&member_id, &["realm-admin"]).await.status, 204);
    let admin_attempt = send(
        Client::new()
            .get(app.url("/admin/realms/acme/users"))
            .header(COOKIE, &cookie_pair),
    )
    .await;
    assert_eq!(admin_attempt.status, 403, "{}", admin_attempt.text);

    let chain_attempt = send(
        Client::new()
            .post(app.url(&format!(
                "/admin/realms/acme/users/{elevated_id}/impersonation"
            )))
            .header(COOKIE, &cookie_pair)
            .header("origin", app.url(""))
            .json(&json!({})),
    )
    .await;
    assert_eq!(chain_attempt.status, 403, "{}", chain_attempt.text);

    // Direct-sign-in protected account mutation (password change) must be refused on impersonated session.
    let pw_attempt = send(
        Client::new()
            .post(app.url("/auth/password"))
            .header(COOKIE, &cookie_pair)
            .header("origin", app.url(""))
            .json(&json!({
                "currentPassword": PASSWORD,
                "newPassword": "new-password-0123456789!"
            })),
    )
    .await;
    assert_eq!(pw_attempt.status, 403, "{}", pw_attempt.text);

    // Verify audit events: both IMPERSONATE and IMPERSONATE_ERROR recorded, plus admin event.
    let events = acme.get("/events?max=100").await;
    assert_eq!(events.status, 200, "{}", events.text);
    let types: Vec<&str> = events
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["type"].as_str())
        .collect();
    assert!(
        types.contains(&"IMPERSONATE"),
        "expected IMPERSONATE in {types:?}"
    );
    assert!(
        types.contains(&"IMPERSONATE_ERROR"),
        "expected IMPERSONATE_ERROR in {types:?}"
    );

    let admin_events = acme.get("/admin-events?max=100").await;
    assert_eq!(admin_events.status, 200, "{}", admin_events.text);
    assert!(
        admin_events.body.as_array().unwrap().iter().any(|e| {
            e["operationType"] == "ACTION"
                && e["resourceType"] == "USER"
                && e["resourcePath"] == format!("users/{member_id}/impersonation")
        }),
        "expected impersonation admin event in {}",
        admin_events.text
    );
}

fn no_redirect_client() -> Client {
    Client::builder().redirect(Policy::none()).build().unwrap()
}

fn pkce_pair() -> (String, String) {
    let verifier = "impersonation-security-verifier-0123456789abcdef0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier.to_string(), challenge)
}

fn extract_csrf(html: &str) -> String {
    let needle = "name=\"csrf\"";
    let pos = html.find(needle).expect("csrf hidden input present");
    let slice = &html[pos..];
    let vpos = slice.find("value=\"").expect("csrf value attribute");
    let rest = &slice[vpos + 7..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

async fn impersonate_cookie(api: &Api<'_>, user_id: &str) -> String {
    let resp = api
        .post(&format!("/users/{user_id}/impersonation"), json!({}))
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.headers
        .get(SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn impersonated_session_cannot_run_kc_actions_or_modify_credentials() {
    let (app, _db, _pool) = setup!("rm_imp_kc_actions");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op,
        realm: "acme",
    };

    let member_id = acme
        .create(
            "/users",
            json!({
                "username": "alice@acme.test",
                "email": "alice@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    let _client = acme
        .create(
            "/clients",
            json!({
                "clientId": "acme-app",
                "secret": SECRET,
                "redirectUris": ["https://acme.example.test/cb"],
                "standardFlowEnabled": true
            }),
        )
        .await;

    let (impersonator, _) = acme.signed_in("imp-actions", &["impersonation"]).await;
    let cookie = impersonate_cookie(&impersonator, &member_id).await;
    let (_, challenge) = pkce_pair();
    let http = no_redirect_client();

    // 1. Application-initiated kc_action (GET with and without prompt=none) must NEVER open /login/action.
    for action in [
        "UPDATE_PASSWORD",
        "UPDATE_EMAIL",
        "CONFIGURE_TOTP",
        "webauthn-register",
        "UPDATE_PROFILE",
    ] {
        for extra in ["", "&prompt=none"] {
            let url = app.url(&format!(
                "/realms/acme/protocol/openid-connect/auth?response_type=code&client_id=acme-app\
                 &redirect_uri=https%3A%2F%2Facme.example.test%2Fcb&scope=openid\
                 &code_challenge={challenge}&code_challenge_method=S256&kc_action={action}{extra}"
            ));
            let resp = send(http.get(&url).header(COOKIE, &cookie)).await;
            let loc = resp
                .headers
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                !loc.contains("/login/action"),
                "kc_action={action} ({extra}) must never reach /login/action: status={} loc={loc}",
                resp.status
            );
            assert!(
                !loc.contains("code="),
                "kc_action={action} ({extra}) must not issue code: loc={loc}"
            );
            if extra == "&prompt=none" {
                assert!(
                    loc.contains("error=login_required") || loc.contains("error=access_denied"),
                    "kc_action={action} prompt=none expected refusal, got status={} loc={loc}",
                    resp.status
                );
            }
        }
    }

    // 2. Demanded required action on the target user must be refused with access_denied, never /login/action.
    assert_eq!(
        acme.put(
            &format!("/users/{member_id}"),
            json!({ "requiredActions": ["UPDATE_PASSWORD"] }),
        )
        .await
        .status,
        204
    );
    let demanded_url = app.url(&format!(
        "/realms/acme/protocol/openid-connect/auth?response_type=code&client_id=acme-app\
         &redirect_uri=https%3A%2F%2Facme.example.test%2Fcb&scope=openid\
         &code_challenge={challenge}&code_challenge_method=S256"
    ));
    let demanded_resp = send(http.get(&demanded_url).header(COOKIE, &cookie)).await;
    let demanded_loc = demanded_resp
        .headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        demanded_loc.contains("error=access_denied"),
        "demanded action on imp session must fail closed with access_denied: status={} loc={demanded_loc}",
        demanded_resp.status
    );
    assert!(!demanded_loc.contains("/login/action"));
    assert!(!demanded_loc.contains("code="));

    // 3. Direct PUT /auth/profile (including phone number) must be refused with 403.
    let profile_put = send(
        Client::new()
            .put(app.url("/auth/profile"))
            .header(COOKIE, &cookie)
            .header(ORIGIN, app.url(""))
            .json(&json!({ "phoneNumber": "+15551234567" })),
    )
    .await;
    assert_eq!(profile_put.status, 403, "{}", profile_put.text);

    // 4. Verify the demanded required action was NOT cleared, then clear it and verify
    //    the target user's original password and email remain intact.
    let before_clear = acme.get(&format!("/users/{member_id}")).await;
    assert_eq!(
        before_clear.body["requiredActions"],
        json!(["UPDATE_PASSWORD"])
    );
    assert_eq!(
        acme.put(
            &format!("/users/{member_id}"),
            json!({ "requiredActions": [] }),
        )
        .await
        .status,
        204
    );
    let login = send(
        Client::new()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "alice@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
}

#[tokio::test]
async fn impersonated_session_is_strictly_pinned_to_origin_org_for_oidc_and_saml() {
    let (app, _db, _pool) = setup!("rm_imp_cross_org");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op.clone(),
        realm: "acme",
    };

    assert_eq!(
        send(
            op.post(app.url("/admin/realms"))
                .json(&json!({ "realm": "globex", "enabled": true }))
        )
        .await
        .status,
        201
    );
    let globex = Api {
        app: &app,
        http: op,
        realm: "globex",
    };

    // Create a user in acme and also add them as an active member of globex (dual-org user).
    let dual_id = acme
        .create(
            "/users",
            json!({
                "username": "dual@example.test",
                "email": "dual@example.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    let globex_org: uuid::Uuid = globex.get("").await.body["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    app.state
        .storage()
        .orgs
        .add_member(
            globex_org,
            dual_id.parse().unwrap(),
            Role::Member,
            MemberStatus::Active,
        )
        .await
        .unwrap();

    // Register an OIDC client and a SAML SP in globex.
    let _globex_oidc = globex
        .create(
            "/clients",
            json!({
                "clientId": "globex-app",
                "secret": SECRET,
                "redirectUris": ["https://globex.example.test/cb"],
                "standardFlowEnabled": true
            }),
        )
        .await;
    let _globex_saml = globex
        .create(
            "/clients",
            json!({
                "clientId": "https://sp.globex.test",
                "protocol": "saml",
                "redirectUris": ["https://sp.globex.test/acs"],
                "attributes": {
                    "saml_assertion_consumer_url_post": "https://sp.globex.test/acs"
                }
            }),
        )
        .await;

    // Impersonate the dual-org user inside acme ONLY.
    let (impersonator, _) = acme.signed_in("imp-cross", &["impersonation"]).await;
    let cookie = impersonate_cookie(&impersonator, &dual_id).await;

    // /auth/me must expose ONLY acme, never globex.
    let me = send(
        Client::new()
            .get(app.url("/auth/me"))
            .header(COOKIE, &cookie),
    )
    .await;
    assert_eq!(me.status, 200, "{}", me.text);
    let orgs = me.body["organizations"].as_array().unwrap();
    assert_eq!(orgs.len(), 1, "{}", me.text);
    assert_eq!(
        orgs[0]["organizationId"],
        me.body["organization"]["organizationId"]
    );
    assert_ne!(orgs[0]["organizationId"], json!(globex_org.to_string()));

    let http = no_redirect_client();
    let (_, challenge) = pkce_pair();

    // 1. OIDC /authorize for globex client MUST NOT reuse the acme impersonation session.
    let oidc_url = app.url(&format!(
        "/realms/globex/protocol/openid-connect/auth?response_type=code&client_id=globex-app\
         &redirect_uri=https%3A%2F%2Fglobex.example.test%2Fcb&scope=openid\
         &code_challenge={challenge}&code_challenge_method=S256"
    ));
    let oidc_resp = send(http.get(&oidc_url).header(COOKIE, &cookie)).await;
    let oidc_loc = oidc_resp
        .headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        oidc_loc.contains("error=access_denied"),
        "cross-org OIDC authorize must fail with access_denied: status={} loc={oidc_loc}",
        oidc_resp.status
    );
    assert!(
        !oidc_loc.contains("code="),
        "must not issue code: {oidc_loc}"
    );

    // 2. SAML SSO for globex SP MUST NOT reuse the acme impersonation session (must redirect to login, no assertion).
    let saml_xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req1234567890" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="https://sp.globex.test/acs"><saml:Issuer>https://sp.globex.test</saml:Issuer></samlp:AuthnRequest>"#,
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        app.url("/realms/globex/protocol/saml"),
    );
    let saml_b64 = BASE64.encode(saml_xml.as_bytes());
    let saml_resp = send(
        http.post(app.url("/realms/globex/protocol/saml"))
            .header(COOKIE, &cookie)
            .form(&[("SAMLRequest", saml_b64.as_str())]),
    )
    .await;
    let saml_loc = saml_resp
        .headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        !saml_resp.text.contains("SAMLResponse"),
        "cross-org SAML must never issue SAMLResponse for imp session: status={} body={}",
        saml_resp.status,
        saml_resp.text
    );
    assert!(
        saml_loc.contains("/login") || saml_resp.status == 403 || saml_resp.status == 400,
        "cross-org SAML must force fresh login or refuse: status={} loc={saml_loc}",
        saml_resp.status
    );
}

#[tokio::test]
async fn impersonated_session_cannot_mutate_account_console_account_api_or_request_offline_access()
{
    let (app, _db, _pool) = setup!("rm_imp_account_offline");
    let (op, _) = realm_with_operator(&app, "acme").await;
    let acme = Api {
        app: &app,
        http: op,
        realm: "acme",
    };

    let member_id = acme
        .create(
            "/users",
            json!({
                "username": "carol@acme.test",
                "email": "carol@acme.test",
                "firstName": "Carol",
                "lastName": "Original",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    let _client = acme
        .create(
            "/clients",
            json!({
                "clientId": "acme-console-app",
                "secret": SECRET,
                "redirectUris": ["https://acme.example.test/cb"],
                "standardFlowEnabled": true,
                "consentRequired": false
            }),
        )
        .await;

    let (impersonator, _) = acme.signed_in("imp-acct", &["impersonation"]).await;
    let cookie = impersonate_cookie(&impersonator, &member_id).await;
    let http = no_redirect_client();

    // 1. Account Console GET (read-only) works, while ALL mutating POST endpoints return 403.
    let console_page = send(
        http.get(app.url("/realms/acme/account/personal-info"))
            .header(COOKIE, &cookie)
            .header(ACCEPT, "text/html"),
    )
    .await;
    assert_eq!(console_page.status, 200, "{}", console_page.text);
    let csrf = extract_csrf(&console_page.text);

    for (path, extra_fields) in [
        (
            "/realms/acme/account/personal-info",
            vec![
                ("firstName", "Hijacked"),
                ("lastName", "User"),
                ("email", "carol@acme.test"),
            ],
        ),
        (
            "/realms/acme/account/signing-in/password",
            vec![
                ("current_password", PASSWORD),
                ("new_password", "new-password-0123456789!"),
                ("confirm_password", "new-password-0123456789!"),
            ],
        ),
        ("/realms/acme/account/signing-in/totp/setup", vec![]),
        (
            "/realms/acme/account/signing-in/totp/confirm",
            vec![("code", "123456")],
        ),
        (
            "/realms/acme/account/linked-accounts/unlink",
            vec![("alias", "google")],
        ),
        ("/realms/acme/account/device-activity/sign-out-all", vec![]),
    ] {
        let mut form: Vec<(&str, &str)> = vec![("csrf", csrf.as_str())];
        form.extend(extra_fields);
        let resp = send(
            http.post(app.url(path))
                .header(COOKIE, &cookie)
                .header(ORIGIN, app.url(""))
                .form(&form),
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "Account Console POST {path} must return 403 on imp session: {}",
            resp.text
        );
    }

    // 2. Requesting `offline_access` on an impersonated session must be refused with access_denied.
    let (verifier, challenge) = pkce_pair();
    let offline_url = app.url(&format!(
        "/realms/acme/protocol/openid-connect/auth?response_type=code&client_id=acme-console-app\
         &redirect_uri=https%3A%2F%2Facme.example.test%2Fcb&scope=openid%20offline_access\
         &code_challenge={challenge}&code_challenge_method=S256"
    ));
    let offline_resp = send(http.get(&offline_url).header(COOKIE, &cookie)).await;
    let offline_loc = offline_resp
        .headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        offline_loc.contains("error=access_denied"),
        "offline_access must be refused on imp session: status={} loc={offline_loc}",
        offline_resp.status
    );
    assert!(!offline_loc.contains("code="));

    // 3. Account API with a Bearer token minted via same-org OIDC from the imp session:
    //    GET /account works (read-only), POST /account and DELETE /account/sessions return 403.
    let ok_url = app.url(&format!(
        "/realms/acme/protocol/openid-connect/auth?response_type=code&client_id=acme-console-app\
         &redirect_uri=https%3A%2F%2Facme.example.test%2Fcb&scope=openid%20profile%20email\
         &code_challenge={challenge}&code_challenge_method=S256"
    ));
    let mut step = send(http.get(&ok_url).header(COOKIE, &cookie)).await;
    let mut loc = step
        .headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // If consent page is shown, approve it so we get an authorization code.
    if loc.contains("/consent") {
        let consent_page = send(http.get(app.url(&loc)).header(COOKIE, &cookie)).await;
        assert_eq!(consent_page.status, 200, "{}", consent_page.text);
        let c_csrf = extract_csrf(&consent_page.text);
        let interaction = loc
            .split("interaction=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        step = send(
            http.post(app.url("/realms/acme/consent"))
                .header(COOKIE, &cookie)
                .header(ORIGIN, app.url(""))
                .form(&[
                    ("interaction", interaction),
                    ("csrf", c_csrf.as_str()),
                    ("decision", "approve"),
                ]),
        )
        .await;
        loc = step
            .headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
    }
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap_or_else(|| {
            panic!(
                "expected auth code in redirect, got status={} loc={loc}",
                step.status
            )
        })
        .split('&')
        .next()
        .unwrap();

    let tok_resp = send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("acme-console-app", Some(SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", "https://acme.example.test/cb"),
                ("code_verifier", verifier.as_str()),
            ]),
    )
    .await;
    assert_eq!(tok_resp.status, 200, "{}", tok_resp.text);
    let access_token = tok_resp.body["access_token"].as_str().unwrap();

    // Account API GET works.
    let acct_get = send(
        Client::new()
            .get(app.url("/realms/acme/account"))
            .header(ACCEPT, "application/json")
            .bearer_auth(access_token),
    )
    .await;
    assert_eq!(acct_get.status, 200, "{}", acct_get.text);
    assert_eq!(acct_get.body["firstName"], json!("Carol"));

    // Account API POST / and DELETE /sessions MUST return 403.
    let acct_post = send(
        Client::new()
            .post(app.url("/realms/acme/account"))
            .header(ACCEPT, "application/json")
            .bearer_auth(access_token)
            .json(&json!({
                "username": "carol@acme.test",
                "email": "carol@acme.test",
                "firstName": "Hijacked",
                "lastName": "Original"
            })),
    )
    .await;
    assert_eq!(acct_post.status, 403, "{}", acct_post.text);

    let acct_del = send(
        Client::new()
            .delete(app.url("/realms/acme/account/sessions"))
            .header(ACCEPT, "application/json")
            .bearer_auth(access_token),
    )
    .await;
    assert_eq!(acct_del.status, 403, "{}", acct_del.text);

    // Verify Carol's profile was never modified.
    let user_after = acme.get(&format!("/users/{member_id}")).await;
    assert_eq!(user_after.body["firstName"], json!("Carol"));

    // 4. Impersonated session MUST NOT leave the organization or revoke Carol's other
    //    real sessions, while self-logout of the impersonated session itself succeeds.
    let real_login = send(
        Client::new()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "carol@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(real_login.status, 200, "{}", real_login.text);
    let real_cookie = real_login
        .headers
        .get(SET_COOKIE)
        .expect("real session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // POST /organizations/current/leave -> 403 Forbidden.
    let leave_attempt = send(
        Client::new()
            .post(app.url("/organizations/current/leave"))
            .header(COOKIE, &cookie)
            .header(ORIGIN, app.url("")),
    )
    .await;
    assert_eq!(leave_attempt.status, 403, "{}", leave_attempt.text);

    // List sessions from imp session: identify Carol's other (real) session and self (imp) session.
    let sess_list = send(
        Client::new()
            .get(app.url("/auth/sessions"))
            .header(COOKIE, &cookie),
    )
    .await;
    assert_eq!(sess_list.status, 200, "{}", sess_list.text);
    let sessions = sess_list.body.as_array().unwrap();
    let other_ref = sessions
        .iter()
        .find(|s| s["current"] == json!(false))
        .expect("Carol's real session listed")["sessionRef"]
        .as_str()
        .unwrap()
        .to_string();
    let self_ref = sessions
        .iter()
        .find(|s| s["current"] == json!(true))
        .expect("impersonated session listed")["sessionRef"]
        .as_str()
        .unwrap()
        .to_string();

    // Revoking Carol's real session from the impersonated session -> 403 Forbidden.
    let revoke_other = send(
        Client::new()
            .delete(app.url(&format!("/auth/sessions/{other_ref}")))
            .header(COOKIE, &cookie)
            .header(ORIGIN, app.url("")),
    )
    .await;
    assert_eq!(revoke_other.status, 403, "{}", revoke_other.text);

    // Self-logout of the impersonated session -> 204 No Content.
    let revoke_self = send(
        Client::new()
            .delete(app.url(&format!("/auth/sessions/{self_ref}")))
            .header(COOKIE, &cookie)
            .header(ORIGIN, app.url("")),
    )
    .await;
    assert_eq!(revoke_self.status, 204, "{}", revoke_self.text);

    // Carol's real session and org membership remain completely intact.
    let real_me = send(
        Client::new()
            .get(app.url("/auth/me"))
            .header(COOKIE, &real_cookie),
    )
    .await;
    assert_eq!(real_me.status, 200, "{}", real_me.text);
    assert_eq!(real_me.body["user"]["userId"], json!(member_id));
}
