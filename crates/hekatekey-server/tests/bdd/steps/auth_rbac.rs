//! Executable BDD steps for Domain 1 (Authentication, Accounts, CSRF, Orgs,
//! Invitations, RBAC, Owner Protection & Cross-Tenant Isolation).

use hekatekey_server::testing::oauth;
use reqwest::header::{HeaderMap, HOST, ORIGIN, SET_COOKIE, WWW_AUTHENTICATE};
use serde_json::{json, Value};

use crate::bdd::runner::StepRegistry;
use crate::bdd::world::{BddWorld, DEFAULT_PASS};

pub fn register(reg: &mut StepRegistry<BddWorld>) {
    // ── Backgrounds & Server Setup ────────────────────────────────────────

    reg.given(
        r#"^an initialized and unsealed Hekatekey server with a configured issuer and public URL$"#,
        |w, _| {
            Box::pin(async move {
                w.settings_patch = json!({});
                w.start_unsealed().await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an initialized and unsealed Hekatekey server with organizations "([^"]+)" and "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.settings_patch = json!({});
                w.start_unsealed().await;
                let org_a = args[0].clone();
                let org_b = args[1].clone();
                w.ensure_user("seed-acme@acme.test", &org_a, DEFAULT_PASS).await;
                w.ensure_user("seed-globex@globex.test", &org_b, DEFAULT_PASS)
                    .await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^the deployment signup policy is "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.update_global_settings(json!({ "signup": args[0] })).await;
                Ok(())
            })
        },
    );

    reg.given(r#"^no user accounts exist yet$"#, |_w, _| {
        Box::pin(async move { Ok(()) })
    });

    reg.given(
        r#"^an existing account with email "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[0], "Existing Org", DEFAULT_PASS).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an active user "([^"]+)" in organization "([^"]+)" with password "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[0], &args[1], &args[2]).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^a signed-in user "([^"]+)" with a session cookie$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[0], "Acme", DEFAULT_PASS).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^a signed-in user "([^"]+)" in organization "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[0], &args[1], DEFAULT_PASS).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^a signed-in "Admin" "([^"]+)" in organization "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let org = args[1].clone();
                w.invite_member("seed-acme@acme.test", &email, "admin", &org)
                    .await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^organization "([^"]+)" has an "Owner" "([^"]+)", a second "Owner" "([^"]+)", an "Admin" "([^"]+)", a "Member" "([^"]+)", and a "Viewer" "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let org = args[0].clone();
                let owner1 = args[1].clone();
                let owner2 = args[2].clone();
                let admin = args[3].clone();
                let member = args[4].clone();
                let viewer = args[5].clone();
                w.ensure_user(&owner1, &org, DEFAULT_PASS).await;
                w.invite_member(&owner1, &owner2, "admin", &org).await;
                // Promote owner2 to owner.
                let o2_id = w.users[&owner2].user_id.clone();
                let o1_client = w.users[&owner1].client.clone();
                let (st, _, b) = oauth::call(
                    o1_client
                        .patch(w.app().url(&format!("/organizations/current/members/{o2_id}")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "role": "owner" })),
                )
                .await;
                if st != 204 {
                    return Err(format!("promote owner2 failed: {st} {b}"));
                }
                w.invite_member(&owner1, &admin, "admin", &org).await;
                w.invite_member(&owner1, &member, "member", &org).await;
                w.invite_member(&owner1, &viewer, "viewer", &org).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^organization "([^"]+)" has a sole active "Owner" "([^"]+)" and an "Admin" "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let org = args[0].clone();
                let sole = args[1].clone();
                let admin = args[2].clone();
                w.ensure_user(&sole, &org, DEFAULT_PASS).await;
                w.invite_member(&sole, &admin, "admin", &org).await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^"([^"]+)" is an "Owner" of both "([^"]+)" and "([^"]+)", currently signed in to "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let org_a = args[1].clone();
                let org_b = args[2].clone();
                let current = args[3].clone();
                w.ensure_user(&email, &org_a, DEFAULT_PASS).await;
                let client = w.users[&email].client.clone();
                let (st, _, me) = oauth::call(
                    client
                        .post(w.app().url("/organizations"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "name": org_b })),
                )
                .await;
                if st != 201 {
                    return Err(format!("create second org failed: {st} {me}"));
                }
                let org_b_id = oauth::org_id(&me);
                w.orgs.insert(org_b.clone(), org_b_id);
                // Switch back to `current`.
                let target_id = w.orgs[&current].clone();
                let (st, _, me2) = oauth::call(
                    client
                        .post(w.app().url("/auth/switch-organization"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "organizationId": target_id })),
                )
                .await;
                if st != 200 {
                    return Err(format!("switch back to {current} failed: {st} {me2}"));
                }
                if let Some(u) = w.users.get_mut(&email) {
                    u.org_id = target_id;
                }
                Ok(())
            })
        },
    );

    // ── Auth Options, Signup, Login, Logout, CSRF ─────────────────────────

    reg.when(
        r#"^an unauthenticated client requests GET "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let url = w.app().url(&args[0]);
                w.send(reqwest::Client::new().get(url)).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^(?:a|another) user (?:signs up|attempts to sign up) with email "([^"]*)", a valid password, and organization "([^"]*)"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let org = args[1].clone();
                let client = oauth::browser();
                let url = w.app().url("/auth/signup");
                w.send(
                    client
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "email": email,
                            "password": DEFAULT_PASS,
                            "organizationName": org,
                        })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a user attempts to sign up with email "([^"]*)", password "([^"]*)", displayName "([^"]*)", and organization "([^"]*)"$"#,
        |w, args| {
            Box::pin(async move {
                let url = w.app().url("/auth/signup");
                w.send(
                    oauth::browser()
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "email": args[0],
                            "password": args[1],
                            "displayName": args[2],
                            "organizationName": args[3],
                        })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" signs in via POST "/auth/login"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let password = w.users[&email].password.clone();
                let client = oauth::browser();
                let url = w.app().url("/auth/login");
                w.send(
                    client
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "email": email, "password": password })),
                )
                .await;
                if w.last_status == 200 {
                    if let Some(tok) = oauth::session_from(&w.last_headers) {
                        w.strings.insert(
                            "last_session_cookie".into(),
                            format!("hekatekey_session={tok}"),
                        );
                    }
                    if let Some(u) = w.users.get_mut(&email) {
                        u.client = client;
                    }
                    w.last_user = Some(email);
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" requests GET "/auth/me" with the (revoked )?session cookie$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let is_revoked = !args[1].is_empty();
                let url = w.app().url("/auth/me");
                if is_revoked {
                    let raw_cookie = w
                        .strings
                        .get("revoked_cookie")
                        .cloned()
                        .ok_or("revoked_cookie was not captured before logout")?;
                    w.send(
                        reqwest::Client::new()
                            .get(url)
                            .header(reqwest::header::COOKIE, raw_cookie),
                    )
                    .await;
                } else {
                    let client = w.users[&email].client.clone();
                    w.send(client.get(url)).await;
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" submits same-origin POST "/auth/logout"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                // Snapshot the cookie header before logout so we can replay it right after.
                let client = w.users[&email].client.clone();
                if let Some(val) = w.strings.get("last_session_cookie").cloned() {
                    w.strings.insert("revoked_cookie".into(), val);
                }
                let url = w.app().url("/auth/logout");
                w.send(client.post(url).header("sec-fetch-site", "same-origin"))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a request is sent to POST "/auth/logout" with the session cookie and header "Sec-Fetch-Site: cross-site"$"#,
        |w, _| {
            Box::pin(async move {
                let email = w
                    .last_user
                    .clone()
                    .ok_or("no active user recorded for CSRF logout check")?;
                let client = w.users[&email].client.clone();
                let url = w.app().url("/auth/logout");
                w.send(client.post(url).header("sec-fetch-site", "cross-site"))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a request is sent to POST "/auth/password" with the session cookie and mismatched "Origin" and "Host" headers$"#,
        |w, _| {
            Box::pin(async move {
                let email = w
                    .last_user
                    .clone()
                    .ok_or("no active user recorded for CSRF password check")?;
                let client = w.users[&email].client.clone();
                let url = w.app().url("/auth/password");
                w.send(
                    client
                        .post(url)
                        .header(ORIGIN, "https://evil.example")
                        .header(HOST, "127.0.0.1")
                        .json(&json!({
                            "currentPassword": DEFAULT_PASS,
                            "newPassword": "AnotherStrongPass#2026!",
                        })),
                )
                .await;
                Ok(())
            })
        },
    );

    // ── Organizations, Invitations, Roles & Cross-Tenant Admin ────────────

    reg.when(
        r#"^"([^"]+)" calls POST "/organizations" with name "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations");
                w.send(
                    client
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "name": args[1] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls PATCH "/organizations/current" with name "([^"]+)" and timezone "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations/current");
                w.send(
                    client
                        .patch(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "name": args[1], "timezone": args[2] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls PUT "/organizations/current/slug" with slug "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations/current/slug");
                w.send(
                    client
                        .put(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "slug": args[1] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/organizations/current/invitations" for "([^"]+)" with role "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations/current/invitations");
                w.send(
                    client
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "email": args[1], "role": args[2] })),
                )
                .await;
                if let Some(tok) = w.last_body["token"].as_str() {
                    w.strings.insert("invitation_token".into(), tok.to_string());
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/invitations/\{token\}/accept" with a valid password and displayName "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let tok = w.strings["invitation_token"].clone();
                let url = w.app().url(&format!("/invitations/{tok}/accept"));
                let client = oauth::browser();
                w.send(
                    client
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "password": DEFAULT_PASS, "displayName": args[1] })),
                )
                .await;
                if w.last_status == 200 {
                    let uid = oauth::user_id(&w.last_body);
                    let oid = oauth::org_id(&w.last_body);
                    w.users.insert(
                        email.clone(),
                        super::super::world::UserSession {
                            email: email.clone(),
                            password: DEFAULT_PASS.to_string(),
                            user_id: uid,
                            org_id: oid,
                            client,
                            totp_secret: None,
                            backup_codes: Vec::new(),
                        },
                    );
                    w.last_user = Some(email);
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" attempts to accept the same invitation token a second time$"#,
        |w, _| {
            Box::pin(async move {
                let tok = w.strings["invitation_token"].clone();
                let url = w.app().url(&format!("/invitations/{tok}/accept"));
                w.send(
                    oauth::browser()
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "password": DEFAULT_PASS, "displayName": "Replay" })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" lists GET "/organizations/current/members"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations/current/members");
                w.send(client.get(url)).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" attempts to change "([^"]+)"'s role via PATCH "/organizations/current/members/\{id\}"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let target_id = w.users[&args[1]].user_id.clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/members/{target_id}"));
                w.send(
                    actor
                        .patch(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "role": "member" })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" (?:changes|attempts to promote|attempts to demote|demotes) "([^"]+)"(?:'s role)? to "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let target_id = w.users[&args[1]].user_id.clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/members/{target_id}"));
                w.send(
                    actor
                        .patch(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "role": args[2] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(r#"^"([^"]+)" attempts to remove "([^"]+)"$"#, |w, args| {
        Box::pin(async move {
            let actor = w.users[&args[0]].client.clone();
            let target_id = w.users[&args[1]].user_id.clone();
            let url = w
                .app()
                .url(&format!("/organizations/current/members/{target_id}"));
            w.send(actor.delete(url).header("sec-fetch-site", "same-origin"))
                .await;
            Ok(())
        })
    });

    reg.when(
        r#"^"([^"]+)" attempts to grant role "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let target_id = w.users["member@acme.test"].user_id.clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/members/{target_id}"));
                w.send(
                    actor
                        .patch(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "role": args[1] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" attempts to demote themselves to "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let self_id = w.users[&args[0]].user_id.clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/members/{self_id}"));
                w.send(
                    actor
                        .patch(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "role": args[1] })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" attempts to remove themselves via DELETE "/organizations/current/members/\{self\}"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let self_id = w.users[&args[0]].user_id.clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/members/{self_id}"));
                w.send(actor.delete(url).header("sec-fetch-site", "same-origin"))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" (?:attempts to leave|calls POST "/organizations/current/leave")(?: via POST "/organizations/current/leave")?$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let url = w.app().url("/organizations/current/leave");
                w.send(actor.post(url).header("sec-fetch-site", "same-origin"))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" transfers ownership to "([^"]+)" via POST "/organizations/current/transfer-ownership"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let target_id = w.users[&args[1]].user_id.clone();
                let url = w.app().url("/organizations/current/transfer-ownership");
                w.send(
                    actor
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "userId": target_id })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls GET "/admin/organizations/\{Globex_id\}/(users|sessions)"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let globex_id = w.orgs["Globex"].clone();
                let url = w
                    .app()
                    .url(&format!("/admin/organizations/{globex_id}/{}", args[1]));
                w.send(actor.get(url)).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/admin/organizations/\{Globex_id\}/users/\{any_user\}/suspend"$"#,
        |w, args| {
            Box::pin(async move {
                let actor = w.users[&args[0]].client.clone();
                let globex_id = w.orgs["Globex"].clone();
                let any_user = uuid::Uuid::new_v4();
                let url = w.app().url(&format!(
                    "/admin/organizations/{globex_id}/users/{any_user}/suspend"
                ));
                w.send(actor.post(url).header("sec-fetch-site", "same-origin"))
                    .await;
                Ok(())
            })
        },
    );

    // ── Common Assertions ─────────────────────────────────────────────────

    reg.then(r#"^the response status should be (\d+)$"#, |w, args| {
        Box::pin(async move {
            let expected: u16 = args[0].parse().unwrap();
            if w.last_status != expected {
                return Err(format!(
                    "expected HTTP {expected}, got {} (body: {})",
                    w.last_status, w.last_text
                ));
            }
            Ok(())
        })
    });

    reg.then(
        r#"^the JSON field "([^"]+)" should be (true|false)$"#,
        |w, args| {
            Box::pin(async move {
                let expected = args[1] == "true";
                let actual = w.json_path(&args[0]).and_then(Value::as_bool);
                if actual != Some(expected) {
                    return Err(format!(
                        "expected JSON '{}' == {expected}, got {:?} (body: {})",
                        args[0], actual, w.last_body
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the JSON field "([^"]+)" should be "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let actual = w.json_path(&args[0]).and_then(Value::as_str);
                if actual != Some(args[1].as_str()) {
                    return Err(format!(
                        "expected JSON '{}' == '{}', got {:?} (body: {})",
                        args[0], args[1], actual, w.last_body
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should set the "([^"]+)" cookie with HttpOnly and SameSite=Lax$"#,
        |w, args| {
            Box::pin(async move {
                let name = &args[0];
                let cookie = find_set_cookie(&w.last_headers, name)
                    .ok_or_else(|| format!("Set-Cookie '{name}' not found"))?;
                if !cookie.contains("HttpOnly") || !cookie.contains("SameSite=Lax") {
                    return Err(format!(
                        "cookie '{name}' missing HttpOnly/SameSite=Lax: {cookie}"
                    ));
                }
                if let Some(pair) = cookie.split(';').next() {
                    w.strings
                        .insert("last_session_cookie".into(), pair.to_string());
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should clear the "([^"]+)" cookie$"#,
        |w, args| {
            Box::pin(async move {
                let name = &args[0];
                let cookie = find_set_cookie(&w.last_headers, name)
                    .ok_or_else(|| format!("clearing Set-Cookie '{name}' not found"))?;
                if !cookie.contains("Max-Age=0") {
                    return Err(format!(
                        "cookie '{name}' not cleared with Max-Age=0: {cookie}"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the JSON body should include organization "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let name = w.last_body["organization"]["name"].as_str();
                if name != Some(args[0].as_str()) {
                    return Err(format!(
                        "expected organization '{}', got {:?}",
                        args[0], name
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should include header "WWW-Authenticate" starting with "Bearer realm=\\"hekatekey\\""$"#,
        |w, _| {
            Box::pin(async move {
                let val = w
                    .last_headers
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !val.starts_with("Bearer realm=\"hekatekey\"") {
                    return Err(format!("unexpected WWW-Authenticate: '{val}'"));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the active organization should switch to "([^"]+)" with role "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let name = w.last_body["organization"]["name"].as_str();
                let role = w.last_body["organization"]["role"].as_str();
                if name != Some(args[0].as_str()) || role != Some(args[1].as_str()) {
                    return Err(format!(
                        "expected org '{}' role '{}', got {:?} / {:?}",
                        args[0], args[1], name, role
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the organization name should be "([^"]+)" and timezone should be "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let name = w.last_body["organization"]["name"].as_str();
                let tz = w.last_body["organization"]["timezone"].as_str();
                if name != Some(args[0].as_str()) || tz != Some(args[1].as_str()) {
                    return Err(format!(
                        "expected name '{}' tz '{}', got {:?} / {:?}",
                        args[0], args[1], name, tz
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should return a one-time invitation token$"#,
        |w, _| {
            Box::pin(async move {
                let tok = w.last_body["token"].as_str().unwrap_or("");
                if tok.len() < 32 {
                    return Err(format!("expected one-time invitation token, got '{tok}'"));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the preview should show organization "([^"]+)", role "([^"]+)", and accountExists (true|false)$"#,
        |w, args| {
            Box::pin(async move {
                let org = w.last_body["organizationName"].as_str();
                let role = w.last_body["role"].as_str();
                let exists = w.last_body["accountExists"].as_bool();
                let exp_exists = args[2] == "true";
                if org != Some(args[0].as_str())
                    || role != Some(args[1].as_str())
                    || exists != Some(exp_exists)
                {
                    return Err(format!("unexpected preview: {}", w.last_body));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^"([^"]+)" should become an active "([^"]+)" of "([^"]+)" without automatically verifying their email$"#,
        |w, args| {
            Box::pin(async move {
                let email = w.last_body["user"]["email"].as_str();
                let role = w.last_body["organization"]["role"].as_str();
                let org = w.last_body["organization"]["name"].as_str();
                if email != Some(args[0].as_str())
                    || role != Some(args[1].as_str())
                    || org != Some(args[2].as_str())
                {
                    return Err(format!("unexpected accept response: {}", w.last_body));
                }
                let invited_client = w
                    .users
                    .get(&args[0])
                    .ok_or_else(|| format!("invited user `{}` session not stored", args[0]))?
                    .client
                    .clone();
                let (st, _, profile) =
                    oauth::call(invited_client.get(w.app().url("/auth/profile"))).await;
                if st != 200 {
                    return Err(format!("GET /auth/profile for invited user failed: {st} {profile}"));
                }
                if profile["emailVerified"].as_bool() != Some(false) {
                    return Err(format!(
                        "expected emailVerified=false after invitation accept, got profile: {profile}"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^"([^"]+)" should hold role "([^"]+)" and "([^"]+)" should hold role "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let (st, _, members) =
                    oauth::call(client.get(w.app().url("/organizations/current/members"))).await;
                if st != 200 {
                    return Err(format!("list members failed: {st} {members}"));
                }
                let arr = members.as_array().ok_or("members not array")?;
                let find_role = |email: &str| {
                    arr.iter()
                        .find(|m| m["email"].as_str() == Some(email))
                        .and_then(|m| m["role"].as_str())
                        .map(str::to_string)
                };
                if find_role(&args[0]).as_deref() != Some(args[1].as_str())
                    || find_role(&args[2]).as_deref() != Some(args[3].as_str())
                {
                    return Err(format!("roles did not match: {members}"));
                }
                Ok(())
            })
        },
    );
}

fn find_set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with(&prefix))
        .map(str::to_string)
}
