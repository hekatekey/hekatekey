//! Who the user of a provider without ID tokens is: what to ask with the
//! access token, and how to read each provider's answer.
//!
//! An email counts as verified only where that provider says so for that
//! account: not because the provider is known to check them.

use serde_json::{Map, Value};
use url::Url;

use super::preset::ProviderPreset;
use super::settings::{claim, ProviderSettings};
use super::{validate_https_url, BrokerError, VerifiedUpstreamIdentity};

/// The name of OpenShift's first administrator, who has no `uid`.
const KUBE_ADMIN: &str = "kube:admin";

/// What to fetch to know the user.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileRequest {
    pub url: String,
    /// The access token goes in the `Authorization` header (otherwise `url`
    /// has it already).
    pub bearer: bool,
    /// Where the provider lists the account's emails, when the profile does
    /// not tell which are verified.
    pub emails_url: Option<String>,
}

fn emails_url(userinfo: &Url) -> String {
    let mut url = userinfo.clone();
    url.set_query(None);
    let path = format!("{}/emails", url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.into()
}

/// The request for the user of `access_token` at `userinfo`.
pub fn profile_request(
    preset: ProviderPreset,
    settings: &ProviderSettings,
    userinfo: &str,
    access_token: &str,
) -> Result<ProfileRequest, BrokerError> {
    let mut url = validate_https_url("userinfo_endpoint", userinfo)?;
    let mut bearer = true;
    let mut emails = None;
    match preset {
        ProviderPreset::Github | ProviderPreset::Bitbucket => emails = Some(emails_url(&url)),
        ProviderPreset::Facebook => {
            let mut fields = "id,name,email,first_name,last_name".to_string();
            if let Some(more) = &settings.profile_fields {
                fields = format!("{fields},{more}");
            }
            url.query_pairs_mut().append_pair("fields", &fields);
        }
        ProviderPreset::X => {
            url.query_pairs_mut()
                .append_pair("user.fields", "confirmed_email");
        }
        ProviderPreset::StackOverflow => {
            bearer = false;
            let key = settings.request_key.as_deref().unwrap_or_default();
            url.query_pairs_mut()
                .append_pair("access_token", access_token)
                .append_pair("key", key);
        }
        ProviderPreset::Tiktok if !url.query_pairs().any(|(name, _)| name == "fields") => {
            url.query_pairs_mut()
                .append_pair("fields", "open_id,union_id,display_name,avatar_url");
        }
        ProviderPreset::Instagram if !url.query_pairs().any(|(name, _)| name == "fields") => {
            url.query_pairs_mut()
                .append_pair("fields", "id,username,account_type");
        }
        _ => {}
    }
    Ok(ProfileRequest {
        url: url.into(),
        bearer,
        emails_url: emails,
    })
}

fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_true(value: Option<&Value>) -> bool {
    value.and_then(Value::as_bool) == Some(true)
}

/// The confirmed address among `emails`, the primary one first.
fn verified_email(emails: &Value, primary: &str, verified: &str) -> Option<String> {
    let confirmed = || {
        let all = emails.as_array().into_iter().flatten();
        all.filter(|e| is_true(e.get(verified)))
    };
    confirmed()
        .find(|e| is_true(e.get(primary)))
        .or_else(|| confirmed().next())
        .and_then(|e| text(e.get("email")))
}

fn unescape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let entity = rest
            .find(';')
            .filter(|end| *end <= 10)
            .map(|end| &rest[1..end]);
        let decoded = entity.and_then(|name| match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            _ => {
                let code = name.strip_prefix('#')?;
                let code = match code.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => code.parse(),
                };
                char::from_u32(code.ok()?).filter(|c| !c.is_control())
            }
        });
        match (entity, decoded) {
            (Some(name), Some(c)) => {
                out.push(c);
                rest = &rest[name.len() + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The name in a Stack Overflow profile address: `/users/{id}/{name}`.
fn name_in_link(link: &str) -> Option<String> {
    let url = Url::parse(link).ok()?;
    let name = url.path_segments()?.nth(2)?.to_string();
    Some(name).filter(|n| !n.is_empty())
}

/// Build Discord's CDN avatar URL from a validated snowflake `id` and `avatar` hash.
fn discord_avatar_url(id: &str, avatar: &str) -> Option<String> {
    if id.is_empty()
        || avatar.is_empty()
        || !id.chars().all(|c| c.is_ascii_digit())
        || !avatar
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let ext = if avatar.starts_with("a_") {
        "gif"
    } else {
        "png"
    };
    Some(format!(
        "https://cdn.discordapp.com/avatars/{id}/{avatar}.{ext}"
    ))
}

/// The user that `profile` (and `emails`, when [`ProfileRequest::emails_url`]
/// was fetched) describes.
pub fn identity_from_profile(
    preset: ProviderPreset,
    settings: &ProviderSettings,
    profile: Map<String, Value>,
    emails: Option<&Value>,
) -> Result<VerifiedUpstreamIdentity, BrokerError> {
    let missing = |what: &str| {
        BrokerError::InvalidProfile(format!("{} did not send `{what}`", preset.display_name()))
    };
    // The part of the answer that is the user.
    let user = match preset {
        ProviderPreset::X => profile.get("data").and_then(Value::as_object).cloned(),
        ProviderPreset::StackOverflow => profile
            .get("items")
            .and_then(|items| items.get(0)?.as_object().cloned()),
        ProviderPreset::Bitbucket if text(profile.get("type")).as_deref() != Some("user") => None,
        ProviderPreset::Slack if profile.get("ok").and_then(Value::as_bool) == Some(false) => None,
        ProviderPreset::Tiktok => {
            let api_error = profile
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .is_some_and(|code| !code.eq_ignore_ascii_case("ok"));
            if api_error {
                None
            } else {
                profile
                    .get("data")
                    .and_then(|data| data.get("user"))
                    .and_then(Value::as_object)
                    .cloned()
            }
        }
        _ => Some(profile),
    };
    let mut user = user.ok_or_else(|| missing("the user"))?;
    let at = |path: &str| text(claim(&user, path));
    let full_name = |given: Option<String>, family: Option<String>| {
        let names: Vec<String> = [given, family].into_iter().flatten().collect();
        (!names.is_empty()).then(|| names.join(" "))
    };

    let subject_path;
    let (subject, username, display_name, email, email_verified);
    match preset {
        ProviderPreset::Github => {
            subject_path = "id";
            subject = at("id");
            username = at("login");
            display_name = at("name");
            let verified = emails.and_then(|e| verified_email(e, "primary", "verified"));
            email_verified = verified.is_some();
            email = verified.or_else(|| at("email"));
        }
        ProviderPreset::Bitbucket => {
            subject_path = "account_id";
            subject = at("account_id");
            username = at("username");
            display_name = at("display_name");
            let list = emails.and_then(|e| e.get("values"));
            email = list.and_then(|e| verified_email(e, "is_primary", "is_confirmed"));
            email_verified = email.is_some();
        }
        // Facebook does not say whether the email was confirmed.
        ProviderPreset::Facebook => {
            subject_path = "id";
            subject = at("id");
            username = at("username");
            display_name = at("name");
            email = at("email");
            email_verified = false;
        }
        // Instagram's Graph API profile does not provide a verified email address.
        ProviderPreset::Instagram => {
            subject_path = "id";
            subject = at("id");
            username = at("username");
            display_name = at("name").or_else(|| username.clone());
            email = None;
            email_verified = false;
        }
        ProviderPreset::Gitlab => {
            subject_path = "id";
            subject = at("id");
            username = at("username");
            display_name = at("name");
            email = at("email");
            // When the account's email was confirmed; a new one replaces the
            // old only then.
            email_verified = at("confirmed_at").is_some();
        }
        ProviderPreset::X => {
            subject_path = "id";
            subject = at("id");
            username = at("username");
            display_name = at("name");
            email = at("confirmed_email");
            email_verified = email.is_some();
        }
        ProviderPreset::Paypal => {
            subject_path = "user_id";
            subject = at("user_id");
            username = None;
            display_name = at("name");
            email = at("email");
            email_verified = super::parse_email_verified(user.get("email_verified"));
        }
        ProviderPreset::Openshift => {
            subject_path = "metadata.uid";
            username = at("metadata.name");
            subject =
                at("metadata.uid").or_else(|| username.clone().filter(|name| name == KUBE_ADMIN));
            display_name = at("fullName");
            email = None;
            email_verified = false;
        }
        ProviderPreset::StackOverflow => {
            subject_path = "user_id";
            subject = at("user_id");
            username = at("link").and_then(|link| name_in_link(&link));
            display_name = at("display_name").map(|name| unescape_html(&name));
            email = None;
            email_verified = false;
        }
        ProviderPreset::Amazon => {
            subject_path = "user_id";
            subject = at("user_id");
            username = None;
            display_name = at("name");
            email = at("email");
            // Login with Amazon does not return an explicit email verification flag.
            email_verified = false;
        }
        ProviderPreset::Tiktok => {
            subject_path = "open_id";
            subject = at("open_id");
            username = at("username");
            display_name = at("display_name");
            email = None;
            email_verified = false;
        }
        ProviderPreset::Discord => {
            subject_path = "id";
            subject = at("id");
            username = at("username");
            display_name = at("global_name");
            email = at("email");
            email_verified = super::parse_email_verified(user.get("verified"));
        }
        ProviderPreset::MercadoLivre => {
            subject_path = "id";
            subject = at("id");
            username = at("nickname");
            display_name = full_name(at("first_name"), at("last_name"));
            email = at("email");
            // Mercado Livre does not return an explicit email verification flag.
            email_verified = false;
        }
        _ => {
            let names = &settings.claims;
            let or = |name: &Option<String>, default: &str| at(name.as_deref().unwrap_or(default));
            subject_path = names.subject.as_deref().unwrap_or("sub");
            subject = at(subject_path);
            username = or(&names.username, "preferred_username");
            display_name = full_name(
                or(&names.given_name, "given_name"),
                or(&names.family_name, "family_name"),
            )
            .or_else(|| or(&names.name, "name"));
            email = or(&names.email, "email");
            // `email_verified` is about `email`, not about another claim.
            let standard = names.email.as_deref().is_none_or(|name| name == "email");
            email_verified = standard && super::parse_email_verified(user.get("email_verified"));
        }
    }
    let subject = subject.ok_or_else(|| missing(subject_path))?;
    // Derive a standard `picture` claim when a social provider returns an
    // avatar hash or provider-specific avatar URL, without overwriting existing
    // raw claims.
    if !user.contains_key("picture") {
        let picture = match preset {
            ProviderPreset::Discord => {
                text(user.get("avatar")).and_then(|hash| discord_avatar_url(&subject, &hash))
            }
            ProviderPreset::Tiktok => text(user.get("avatar_url")),
            _ => None,
        };
        if let Some(url) = picture {
            user.insert("picture".into(), Value::String(url));
        }
    }
    let email = email.map(|e| e.to_ascii_lowercase());
    Ok(VerifiedUpstreamIdentity {
        subject,
        former_subject: None,
        email_verified: email_verified && email.is_some(),
        email,
        display_name: display_name.or_else(|| username.clone()),
        username,
        raw_claims: user,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn identity(preset: ProviderPreset, profile: Value) -> VerifiedUpstreamIdentity {
        identity_with(preset, json!({}), profile, None)
    }

    fn identity_with(
        preset: ProviderPreset,
        settings: Value,
        profile: Value,
        emails: Option<Value>,
    ) -> VerifiedUpstreamIdentity {
        let settings = serde_json::from_value(settings).unwrap();
        let profile = profile.as_object().unwrap().clone();
        identity_from_profile(preset, &settings, profile, emails.as_ref()).unwrap()
    }

    fn email(identity: &VerifiedUpstreamIdentity) -> (Option<&str>, bool) {
        (identity.email.as_deref(), identity.email_verified)
    }

    #[test]
    fn github_takes_a_verified_address_from_the_list() {
        let user = json!({"id": 7, "login": "ada", "name": "Ada", "email": "old@example.com"});
        let list = json!([
            {"email": "Old@example.com", "primary": true, "verified": false},
            {"email": "New@example.com", "primary": false, "verified": true},
        ]);
        let with = identity_with(ProviderPreset::Github, json!({}), user.clone(), Some(list));
        assert_eq!(with.subject, "7");
        assert_eq!(with.username.as_deref(), Some("ada"));
        assert_eq!(email(&with), (Some("new@example.com"), true));
        assert_eq!(
            email(&identity(ProviderPreset::Github, user)),
            (Some("old@example.com"), false)
        );
    }

    #[test]
    fn facebook_never_vouches_for_an_email() {
        let user = json!({"id": "1", "name": "Ada", "email": "a@example.com", "email_verified": true, "verified": true});
        let found = identity(ProviderPreset::Facebook, user);
        assert_eq!(email(&found), (Some("a@example.com"), false));
    }

    #[test]
    fn gitlab_says_when_an_email_was_confirmed() {
        let mut user = json!({"id": 3, "username": "ada", "email": "a@example.com"});
        for (at, verified) in [(json!(null), false), (json!("2026-01-01T00:00:00Z"), true)] {
            user["confirmed_at"] = at;
            let found = identity(ProviderPreset::Gitlab, user.clone());
            assert_eq!(email(&found), (Some("a@example.com"), verified));
        }
    }

    #[test]
    fn x_and_bitbucket_send_only_confirmed_addresses() {
        let x = |data: Value| identity(ProviderPreset::X, json!({ "data": data }));
        let with = x(json!({"id": "9", "username": "ada", "confirmed_email": "a@example.com"}));
        assert_eq!(email(&with), (Some("a@example.com"), true));
        assert_eq!(with.display_name.as_deref(), Some("ada"));
        assert_eq!(
            email(&x(json!({"id": "9", "username": "ada"}))),
            (None, false)
        );

        let user = json!({"type": "user", "account_id": "557058:x", "display_name": "Ada"});
        for (confirmed, expected) in [
            (true, (Some("a@example.com"), true)),
            (false, (None, false)),
        ] {
            let list = json!({"values": [
                {"email": "a@example.com", "is_primary": true, "is_confirmed": confirmed}
            ]});
            let preset = ProviderPreset::Bitbucket;
            let found = identity_with(preset, json!({}), user.clone(), Some(list));
            assert_eq!(found.subject, "557058:x");
            assert_eq!(email(&found), expected);
        }
    }

    #[test]
    fn openshift_and_stack_overflow_have_names_and_no_email() {
        let user = json!({"metadata": {"name": "ada", "uid": "u-1"}, "fullName": "Ada"});
        let found = identity(ProviderPreset::Openshift, user);
        assert_eq!(
            (found.subject.as_str(), email(&found)),
            ("u-1", (None, false))
        );
        let admin = json!({"metadata": {"name": "kube:admin"}});
        assert_eq!(
            identity(ProviderPreset::Openshift, admin).subject,
            "kube:admin"
        );
        let answer = json!({"items": [{
            "user_id": 5, "display_name": "Ada &amp; &#201;va &x;",
            "link": "https://stackoverflow.com/users/5/ada-eva"
        }]});
        let found = identity(ProviderPreset::StackOverflow, answer);
        assert_eq!(found.subject, "5");
        assert_eq!(found.username.as_deref(), Some("ada-eva"));
        assert_eq!(found.display_name.as_deref(), Some("Ada & \u{c9}va &x;"));
    }

    #[test]
    fn a_generic_provider_is_read_by_its_claim_names() {
        let user = json!({
            "sub": "standard", "email": "a@example.com", "email_verified": true,
            "user": {"id": 12, "mail": "b@example.com"}, "nick": "ada",
        });
        let preset = ProviderPreset::GenericOauth2;
        let standard = identity(preset, user.clone());
        assert_eq!(standard.subject, "standard");
        assert_eq!(email(&standard), (Some("a@example.com"), true));
        let names = json!({"claims": {
            "subject": "user.id", "email": "user.mail", "username": "nick"
        }});
        let named = identity_with(preset, names, user, None);
        assert_eq!(named.subject, "12");
        // `email_verified` was said of the other address.
        assert_eq!(email(&named), (Some("b@example.com"), false));
        assert_eq!(named.username.as_deref(), Some("ada"));
    }

    #[test]
    fn an_answer_without_a_user_is_refused() {
        let none = ProviderSettings::default();
        for (preset, answer) in [
            (ProviderPreset::Github, json!({"login": "ada"})),
            (ProviderPreset::X, json!({"errors": []})),
            (
                ProviderPreset::Bitbucket,
                json!({"type": "team", "account_id": "1"}),
            ),
            (ProviderPreset::StackOverflow, json!({"items": []})),
            (
                ProviderPreset::Openshift,
                json!({"metadata": {"name": "ada"}}),
            ),
            (ProviderPreset::GenericOauth2, json!({"sub": ""})),
            (ProviderPreset::GenericOauth2, json!({"sub": {"a": 1}})),
        ] {
            let answer = answer.as_object().unwrap().clone();
            let refused = identity_from_profile(preset, &none, answer, None);
            assert!(
                matches!(refused, Err(BrokerError::InvalidProfile(_))),
                "{preset}"
            );
        }
    }

    #[test]
    fn requests_ask_what_each_provider_needs() {
        let settings = |v: Value| serde_json::from_value::<ProviderSettings>(v).unwrap();
        let ask = |preset: ProviderPreset, given: Value| {
            let given = settings(given);
            let url = preset.endpoints(&given).userinfo.unwrap();
            profile_request(preset, &given, &url, "t&k").unwrap()
        };
        let facebook = ask(
            ProviderPreset::Facebook,
            json!({"profileFields": "birthday"}),
        );
        assert!(
            facebook.url.ends_with("last_name%2Cbirthday"),
            "{}",
            facebook.url
        );
        assert!(facebook.bearer);
        let overflow = ask(ProviderPreset::StackOverflow, json!({"requestKey": "K"}));
        assert!(!overflow.bearer);
        assert!(
            overflow.url.ends_with("&access_token=t%26k&key=K"),
            "{}",
            overflow.url
        );
        assert_eq!(
            ask(ProviderPreset::Github, json!({})).emails_url.as_deref(),
            Some("https://api.github.com/user/emails")
        );
        let tiktok_default = ask(ProviderPreset::Tiktok, json!({}));
        assert!(tiktok_default.bearer);
        assert_eq!(
            tiktok_default.url,
            "https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,display_name,avatar_url"
        );
        let tiktok_bare = profile_request(
            ProviderPreset::Tiktok,
            &ProviderSettings::default(),
            "https://open.tiktokapis.com/v2/user/info/",
            "tok",
        )
        .unwrap();
        assert!(
            tiktok_bare
                .url
                .contains("fields=open_id%2Cunion_id%2Cdisplay_name%2Cavatar_url"),
            "{}",
            tiktok_bare.url
        );
    }

    #[test]
    fn amazon_and_mercado_livre_never_vouch_for_an_email() {
        let amazon = identity(
            ProviderPreset::Amazon,
            json!({
                "user_id": "amzn1.account.ABC123",
                "email": "Ada@Example.com",
                "name": "Ada Lovelace",
                "email_verified": true,
            }),
        );
        assert_eq!(amazon.subject, "amzn1.account.ABC123");
        assert_eq!(amazon.display_name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(email(&amazon), (Some("ada@example.com"), false));

        let ml = identity(
            ProviderPreset::MercadoLivre,
            json!({
                "id": 987654321,
                "email": "Ada@Mercado.test",
                "first_name": "Ada",
                "last_name": "Lovelace",
                "nickname": "ADALOVELACE",
                "email_verified": true,
            }),
        );
        assert_eq!(ml.subject, "987654321");
        assert_eq!(ml.username.as_deref(), Some("ADALOVELACE"));
        assert_eq!(ml.display_name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(email(&ml), (Some("ada@mercado.test"), false));

        let ml_nick_only = identity(
            ProviderPreset::MercadoLivre,
            json!({
                "id": 42,
                "email": "nick@mercado.test",
                "nickname": "ONLYNICK",
            }),
        );
        assert_eq!(ml_nick_only.display_name.as_deref(), Some("ONLYNICK"));
    }

    #[test]
    fn tiktok_extracts_nested_user_without_email_and_rejects_api_errors() {
        let profile = json!({
            "data": {
                "user": {
                    "open_id": "open-123",
                    "union_id": "union-456",
                    "display_name": "Ada on TikTok",
                    "avatar_url": "https://p16.tiktokcdn.example/avatar.jpg",
                }
            },
            "error": { "code": "ok", "message": "", "log_id": "log-1" }
        });
        let found = identity(ProviderPreset::Tiktok, profile);
        assert_eq!(found.subject, "open-123");
        assert_eq!(found.display_name.as_deref(), Some("Ada on TikTok"));
        assert_eq!(email(&found), (None, false));
        assert_eq!(
            found.raw_claims.get("union_id").and_then(Value::as_str),
            Some("union-456")
        );
        assert_eq!(
            found.raw_claims.get("avatar_url").and_then(Value::as_str),
            Some("https://p16.tiktokcdn.example/avatar.jpg")
        );
        assert_eq!(
            found.raw_claims.get("picture").and_then(Value::as_str),
            Some("https://p16.tiktokcdn.example/avatar.jpg")
        );

        let union_only = json!({
            "data": { "user": { "union_id": "union-only", "display_name": "Union User" } },
            "error": { "code": "ok" }
        });
        let missing_open_id = identity_from_profile(
            ProviderPreset::Tiktok,
            &ProviderSettings::default(),
            union_only.as_object().unwrap().clone(),
            None,
        );
        assert!(matches!(
            missing_open_id,
            Err(BrokerError::InvalidProfile(_))
        ));

        let slack_err = json!({
            "ok": false,
            "error": "invalid_auth",
            "sub": "U0R7JM",
            "email": "spoof@acme.test",
        });
        let slack_refused = identity_from_profile(
            ProviderPreset::Slack,
            &ProviderSettings::default(),
            slack_err.as_object().unwrap().clone(),
            None,
        );
        assert!(matches!(slack_refused, Err(BrokerError::InvalidProfile(_))));

        let api_err = json!({
            "data": { "user": { "open_id": "open-123" } },
            "error": { "code": "access_token_invalid", "message": "expired" }
        });
        let refused = identity_from_profile(
            ProviderPreset::Tiktok,
            &ProviderSettings::default(),
            api_err.as_object().unwrap().clone(),
            None,
        );
        assert!(matches!(refused, Err(BrokerError::InvalidProfile(_))));
    }

    #[test]
    fn discord_maps_verified_display_name_and_avatar() {
        let verified = identity(
            ProviderPreset::Discord,
            json!({
                "id": "80351110224678912",
                "username": "nelly",
                "global_name": "Nelly",
                "email": "Nelly@Discord.test",
                "verified": true,
                "avatar": "8342729096ea3675442027381ff50dfe",
            }),
        );
        assert_eq!(verified.subject, "80351110224678912");
        assert_eq!(verified.username.as_deref(), Some("nelly"));
        assert_eq!(verified.display_name.as_deref(), Some("Nelly"));
        assert_eq!(email(&verified), (Some("nelly@discord.test"), true));
        assert_eq!(
            verified.raw_claims.get("picture").and_then(Value::as_str),
            Some("https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png")
        );

        let unverified = identity(
            ProviderPreset::Discord,
            json!({
                "id": "80351110224678913",
                "username": "ada_d",
                "global_name": null,
                "email": "ada@discord.test",
                "verified": false,
                "avatar": "a_animatedhash",
            }),
        );
        assert_eq!(unverified.display_name.as_deref(), Some("ada_d"));
        assert_eq!(email(&unverified), (Some("ada@discord.test"), false));
        assert_eq!(
            unverified.raw_claims.get("picture").and_then(Value::as_str),
            Some("https://cdn.discordapp.com/avatars/80351110224678913/a_animatedhash.gif")
        );
    }

    #[test]
    fn instagram_extracts_id_and_username_and_never_trusts_email() {
        let found = identity(
            ProviderPreset::Instagram,
            json!({
                "id": "17841405793187218",
                "username": "ada_ig",
                "account_type": "PERSONAL",
                "email": "spoof@example.test",
                "email_verified": true,
            }),
        );
        assert_eq!(found.subject, "17841405793187218");
        assert_eq!(found.username.as_deref(), Some("ada_ig"));
        assert_eq!(found.display_name.as_deref(), Some("ada_ig"));
        assert_eq!(email(&found), (None, false));

        let req = profile_request(
            ProviderPreset::Instagram,
            &ProviderSettings::default(),
            "https://graph.instagram.com/me",
            "tok",
        )
        .unwrap();
        assert!(req.bearer);
        assert!(req.url.contains("fields=id%2Cusername%2Caccount_type"));
    }
}
