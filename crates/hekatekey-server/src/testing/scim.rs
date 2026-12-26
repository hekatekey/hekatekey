//! Shared set-up for the SCIM end-to-end tests: a server over a scratch
//! database, an organization with its owner signed in, a SCIM token for it,
//! and small request helpers.

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};

use super::{isolated_pool, spawn, App, TestDb};

pub const PASSWORD: &str = "correct horse battery staple";
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SEARCH_REQUEST: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";
pub const BULK_REQUEST: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
pub const BULK_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
pub const SCIM_JSON: &str = "application/scim+json";

/// A response: status, headers, JSON body (`Null` when empty).
#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Value,
    pub text: String,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    /// Asserts this is a SCIM error with `status` (and `scim_type`).
    pub fn assert_error(&self, status: u16, scim_type: Option<&str>) {
        assert_eq!(self.status, status, "{}", self.text);
        assert_eq!(self.body["schemas"], json!([ERROR_SCHEMA]), "{}", self.text);
        assert_eq!(
            self.body["status"],
            json!(status.to_string()),
            "{}",
            self.text
        );
        match scim_type {
            Some(kind) => assert_eq!(self.body["scimType"], kind, "{}", self.text),
            None => assert!(self.body.get("scimType").is_none(), "{}", self.text),
        }
        assert!(
            self.body["detail"].as_str().is_some_and(|d| !d.is_empty()),
            "{}",
            self.text
        );
    }
}

pub async fn send(request: reqwest::RequestBuilder) -> Resp {
    let response = request.send().await.expect("request sent");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    Resp {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

pub fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client")
}

pub fn bearer(token: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client")
}

/// An organization with its owner, and a SCIM client for it.
pub struct Scim {
    pub app: App,
    pub pool: sqlx::PgPool,
    pub org: String,
    pub owner: reqwest::Client,
    pub owner_id: String,
    pub token: String,
    pub http: reqwest::Client,
}

pub async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let resp =
        send(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(resp.status, 201, "signup {email}: {}", resp.text);
    (client, resp.body)
}

/// Mint a SCIM token for `org` as `admin`.
pub async fn mint(app: &App, admin: &reqwest::Client, org: &str, request: Value) -> Value {
    let resp = send(
        admin
            .post(app.url(&format!("/admin/organizations/{org}/scim-tokens")))
            .json(&request),
    )
    .await;
    assert_eq!(resp.status, 201, "mint: {}", resp.text);
    resp.body
}

/// Create a member of `admin`'s organization with a user name, [`PASSWORD`]
/// and, unless `None`, an email; their id. An email-shaped `user_name` is the
/// email when there is no other.
pub async fn provision(
    app: &App,
    admin: &super::oidc::User,
    user_name: &str,
    email: Option<&str>,
) -> String {
    let minted = mint(app, &admin.api, &admin.org, json!({ "name": "idp" })).await;
    let created = bearer(minted["token"].as_str().unwrap())
        .post(app.url(&format!("/scim/v2/{}/Users", admin.org)))
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": user_name,
            "password": PASSWORD,
            "emails": email.iter().map(|e| json!({ "value": e })).collect::<Vec<_>>(),
        }));
    let created = send(created).await;
    assert_eq!(created.status, 201, "{}", created.text);
    created.body["id"].as_str().unwrap().to_string()
}

/// A server with `settings` patched in, an owner and a SCIM token.
pub async fn setup_with(label: &str, settings: Value) -> Option<(Scim, TestDb)> {
    let (pool, db) = isolated_pool(label).await?;
    let app = spawn(&pool, settings).await;
    let (owner, me) = signup(&app, "owner@example.com", "Acme").await;
    let org = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let owner_id = me["user"]["userId"].as_str().unwrap().to_string();
    let minted = mint(&app, &owner, &org, json!({ "name": "idp" })).await;
    let token = minted["token"].as_str().unwrap().to_string();
    let http = bearer(&token);
    Some((
        Scim {
            app,
            pool,
            org,
            owner,
            owner_id,
            token,
            http,
        },
        db,
    ))
}

pub async fn setup(label: &str) -> Option<(Scim, TestDb)> {
    setup_with(label, json!({})).await
}

impl Scim {
    /// The SCIM base path of the organization, relative to the server.
    pub fn base(&self) -> String {
        format!("/scim/v2/{}", self.org)
    }

    pub fn url(&self, path: &str) -> String {
        self.app.url(&format!("{}{path}", self.base()))
    }

    /// The absolute base URL resources are located under.
    pub fn location(&self, path: &str) -> String {
        self.url(path)
    }

    pub async fn get(&self, path: &str) -> Resp {
        send(self.http.get(self.url(path))).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Resp {
        send(
            self.http
                .post(self.url(path))
                .header(CONTENT_TYPE, SCIM_JSON)
                .body(body.to_string()),
        )
        .await
    }

    pub async fn put(&self, path: &str, body: Value) -> Resp {
        send(
            self.http
                .put(self.url(path))
                .header(CONTENT_TYPE, SCIM_JSON)
                .body(body.to_string()),
        )
        .await
    }

    pub async fn patch(&self, path: &str, operations: Value) -> Resp {
        send(
            self.http
                .patch(self.url(path))
                .header(CONTENT_TYPE, SCIM_JSON)
                .body(json!({ "schemas": [PATCH_OP], "Operations": operations }).to_string()),
        )
        .await
    }

    pub async fn delete(&self, path: &str) -> Resp {
        send(self.http.delete(self.url(path))).await
    }

    /// Create a User from `body` (schemas added), asserting 201.
    pub async fn create_user(&self, body: Value) -> Value {
        let mut body = body;
        if body.get("schemas").is_none() {
            body["schemas"] = json!([USER_SCHEMA]);
        }
        let resp = self.post("/Users", body).await;
        assert_eq!(resp.status, 201, "create user: {}", resp.text);
        resp.body
    }

    /// Create a User named `user_name` with a work email.
    pub async fn user(&self, user_name: &str) -> Value {
        self.create_user(json!({
            "userName": user_name,
            "emails": [{ "value": format!("{user_name}@example.com"), "type": "work", "primary": true }]
        }))
        .await
    }

    pub async fn group(&self, name: &str, members: &[&str]) -> Value {
        let resp = self
            .post(
                "/Groups",
                json!({
                    "schemas": [GROUP_SCHEMA],
                    "displayName": name,
                    "members": members.iter().map(|m| json!({ "value": m })).collect::<Vec<_>>()
                }),
            )
            .await;
        assert_eq!(resp.status, 201, "create group: {}", resp.text);
        resp.body
    }

    /// `(status, body)` of a query.
    pub async fn query(&self, path_and_query: &str) -> Resp {
        self.get(path_and_query).await
    }

    /// The ids in a ListResponse.
    pub fn ids(list: &Value) -> Vec<String> {
        list["Resources"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|r| r["id"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Percent-encode a query value.
pub fn enc(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}
