//! The mail server of a realm (its `smtpServer`): keeping it, and sending
//! through it.
//!
//! Its fields are kept with the password, which is sealed and reads as the
//! mask. The host is an address someone else than the operator of this
//! process chose, so it is reached under the rules of [`crate::outbound`].

use std::sync::Arc;
use std::time::Instant;

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::RealmMailServer;
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::smtp_server::{
    kept, same_login, Sender, SmtpSecurity, SmtpServer, MASKED, PASSWORD,
};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::settings::EffectiveSettings;
use crate::smtp::{SmtpConfig, SmtpMailer, SmtpTls};
use crate::HekatekeyState;

/// The field of a realm.
pub(crate) const FIELD: &str = "smtpServer";

fn label(org_id: Uuid) -> String {
    format!("realm-smtp-password:{org_id}")
}

enum Password {
    None,
    Keep(SealedPrivateKey),
    Set(String),
}

/// A mail server to keep instead of the one there is.
pub(crate) struct Change {
    fields: Map<String, Value>,
    password: Password,
}

/// What `body` changes about the mail server the realm has; `None` when it
/// repeats it or says nothing.
pub(crate) fn change(
    body: &Map<String, Value>,
    current: Option<RealmMailServer>,
) -> Result<Option<Change>, String> {
    let given = match body.get(FIELD) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(given)) => given,
        Some(_) => return Err(format!("{FIELD}: an object")),
    };
    let (before, sealed) = current
        .map(|current| (current.fields, current.password))
        .unwrap_or_default();
    let Some(server) = SmtpServer::parse(given)? else {
        let none = Change {
            fields: Map::new(),
            password: Password::None,
        };
        return Ok((!before.is_empty()).then_some(none));
    };
    let mut fields = kept(given);
    let given = fields.get(PASSWORD).and_then(Value::as_str);
    let password = match (given, sealed) {
        _ if server.user.is_none() => Password::None,
        (None, _) => return Err(format!("{FIELD}.{PASSWORD}: required with `auth`")),
        (Some(MASKED), None) => {
            return Err(format!(
                "{FIELD}.{PASSWORD}: `{MASKED}` stands for the one kept, and there is none"
            ));
        }
        (Some(MASKED), Some(_)) if !same_login(&fields, &before) => {
            return Err(format!(
                "{FIELD}.{PASSWORD}: write it again, because the server, the user or the \
                 encryption changes"
            ));
        }
        (Some(MASKED), Some(sealed)) => Password::Keep(sealed),
        (Some(password), _) => Password::Set(password.to_string()),
    };
    if let Password::Set(_) = password {
        fields.insert(PASSWORD.to_string(), Value::from(MASKED));
    } else if fields == before {
        return Ok(None);
    }
    Ok(Some(Change { fields, password }))
}

impl Change {
    /// What the audit log says changed. Never the password itself.
    pub(crate) fn told(&self) -> Vec<String> {
        let mut told = vec![FIELD.to_string()];
        if let Password::Set(_) = self.password {
            told.push(format!("{FIELD}.{PASSWORD}"));
        }
        told
    }

    /// The server to keep for `org_id`, `None` for no server. Fails while
    /// this process is sealed, if there is a new password.
    pub(crate) fn seal(
        self,
        state: &HekatekeyState,
        org_id: Uuid,
    ) -> Result<Option<RealmMailServer>, Error> {
        if self.fields.is_empty() {
            return Ok(None);
        }
        let password = match self.password {
            Password::None => None,
            Password::Keep(sealed) => Some(sealed),
            Password::Set(password) => {
                let password = password.as_bytes();
                Some(state.tokens.seal_secret(&label(org_id), password)?)
            }
        };
        Ok(Some(RealmMailServer {
            fields: self.fields,
            password,
        }))
    }
}

/// The mailer of `org_id`'s own server, if it has one.
async fn own(state: &HekatekeyState, org_id: Uuid) -> Result<Option<SmtpMailer>, Error> {
    let Some(store) = state.storage.keycloak.as_deref() else {
        return Ok(None);
    };
    let failed = |why: String| Error::Internal(format!("the realm's mail server: {why}"));
    let Some(kept) = store.realm_mail_server(org_id).await? else {
        return Ok(None);
    };
    let Some(server) = SmtpServer::parse(&kept.fields).map_err(failed)? else {
        return Ok(None);
    };
    let password = match &server.user {
        None => None,
        Some(_) => {
            let sealed = kept.password;
            let sealed = sealed.ok_or_else(|| failed("its password is missing".to_string()))?;
            let password = state.tokens.open_secret(&label(org_id), &sealed)?;
            Some(String::from_utf8_lossy(&password).into_owned())
        }
    };
    let started = Instant::now();
    let addresses = state
        .outbound
        .smtp_addresses(&server.host, server.timeout)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let mailbox = |sender: Sender| crate::smtp::mailbox(sender.name, &sender.address);
    SmtpMailer::new(SmtpConfig {
        host: server.host,
        addresses: Some(addresses),
        port: server.port,
        from: mailbox(server.from).map_err(failed)?,
        reply_to: server.reply_to.map(mailbox).transpose().map_err(failed)?,
        envelope_from: server.envelope_from,
        username: server.user,
        password,
        tls: match server.security {
            SmtpSecurity::Tls => SmtpTls::Wrapper,
            SmtpSecurity::StartTls => SmtpTls::StartTls,
            SmtpSecurity::None => SmtpTls::None,
        },
        // Finding the server is part of the send.
        timeout: server.timeout.saturating_sub(started.elapsed()),
        trusted_cas: state.outbound.trusted_cas().to_vec(),
    })
    .map(Some)
    .map_err(failed)
}

/// Send `message` through the server named in `settings`. A password of
/// [`MASKED`] is the realm's saved basic password when `settings` names the
/// same login. Anything else about the send is `Err`; the route says only
/// that the email was not sent.
pub(crate) async fn send_test(
    state: &HekatekeyState,
    org_id: Uuid,
    settings: &Map<String, Value>,
    message: &EmailMessage,
) -> Result<(), String> {
    let mut settings = settings.clone();
    if settings.get(PASSWORD).and_then(Value::as_str) == Some(MASKED) {
        if let Some(stored) = saved_server(state, org_id).await? {
            if same_basic_login(&settings, &stored.fields) {
                if let Some(sealed) = stored.password {
                    let opened = state
                        .tokens
                        .open_secret(&label(org_id), &sealed)
                        .map_err(|e| e.to_string())?;
                    let password = String::from_utf8_lossy(&opened).into_owned();
                    settings.insert(PASSWORD.to_string(), Value::String(password));
                }
            }
        }
    }
    let Some(server) = SmtpServer::parse(&settings)? else {
        return Err("smtpServer.host: required".to_string());
    };
    let password = match &server.user {
        None => None,
        Some(_) => {
            let password = settings
                .get(PASSWORD)
                .and_then(Value::as_str)
                .filter(|password| !password.is_empty())
                .ok_or_else(|| format!("{FIELD}.{PASSWORD}: required with `auth`"))?;
            Some(password.to_string())
        }
    };
    let started = Instant::now();
    let addresses = state
        .outbound
        .smtp_addresses(&server.host, server.timeout)
        .await
        .map_err(|e| e.to_string())?;
    let mailbox = |sender: Sender| crate::smtp::mailbox(sender.name, &sender.address);
    let mailer = SmtpMailer::new(SmtpConfig {
        host: server.host,
        addresses: Some(addresses),
        port: server.port,
        from: mailbox(server.from)?,
        reply_to: server.reply_to.map(mailbox).transpose()?,
        envelope_from: server.envelope_from,
        username: server.user,
        password,
        tls: match server.security {
            SmtpSecurity::Tls => SmtpTls::Wrapper,
            SmtpSecurity::StartTls => SmtpTls::StartTls,
            SmtpSecurity::None => SmtpTls::None,
        },
        timeout: server.timeout.saturating_sub(started.elapsed()),
        trusted_cas: state.outbound.trusted_cas().to_vec(),
    })?;
    mailer.send(message).await.map_err(|e| e.to_string())
}

async fn saved_server(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Option<RealmMailServer>, String> {
    let Some(store) = state.storage.keycloak.as_deref() else {
        return Ok(None);
    };
    store
        .realm_mail_server(org_id)
        .await
        .map_err(|e| e.to_string())
}

/// Whether `settings` may use the password kept with `stored`. Keycloak
/// reuses it only for the same basic login: `auth` is the word `true` in
/// any case, and the host, port, user, protection and sender match as
/// written. A missing member is `false`, `25`, `basic` or empty.
fn same_basic_login(settings: &Map<String, Value>, stored: &Map<String, Value>) -> bool {
    let word = |fields: &Map<String, Value>, name: &str, default: &str| match fields.get(name) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(Value::Number(value)) => value.to_string(),
        _ => default.to_string(),
    };
    let auth =
        |fields: &Map<String, Value>| word(fields, "auth", "false").eq_ignore_ascii_case("true");
    let basic = |fields: &Map<String, Value>| {
        word(fields, "authType", "basic").eq_ignore_ascii_case("basic")
    };
    let same =
        |name: &str, default: &str| word(settings, name, default) == word(stored, name, default);
    auth(settings)
        && auth(stored)
        && basic(settings)
        && basic(stored)
        && same("host", "")
        && same("port", "25")
        && same("user", "")
        && same("ssl", "false")
        && same("starttls", "false")
        && same("from", "")
        && same("replyTo", "")
        && same("envelopeFrom", "")
        && same("authTokenUrl", "")
        && same("authTokenClientId", "")
        && same("authTokenScope", "")
}

/// Who delivers `org_id`'s mail: its own server, or the deployment's when it
/// has none. An own server that cannot be used is an error, never a reason
/// to send as someone else.
pub(crate) async fn mailer_of(
    state: &HekatekeyState,
    org_id: Uuid,
    settings: &EffectiveSettings,
) -> Result<Arc<dyn Mailer>, Error> {
    Ok(match own(state, org_id).await? {
        Some(own) => Arc::new(own),
        None => state.mailer(settings),
    })
}

/// Whether `org_id` has a mail server of its own.
pub(crate) async fn has_own(state: &HekatekeyState, org_id: Uuid) -> bool {
    let Some(store) = state.storage.keycloak.as_deref() else {
        return false;
    };
    let kept = store.realm_mail_server(org_id).await;
    kept.is_ok_and(|kept| kept.is_some())
}

/// The organization that writes about `user_id`'s account, which is not
/// always one organization's: a link that changes the password opens the
/// account in all of its organizations, and the whole platform when it is an
/// operator's. Then the deployment does (`None`), and none of them may see or
/// say what it writes.
pub(crate) async fn sender_about(
    state: &HekatekeyState,
    user_id: Uuid,
) -> Result<Option<Uuid>, Error> {
    if state.storage.admin.is_platform_admin(user_id).await? {
        return Ok(None);
    }
    let organizations = state.orgs.list_organizations_for_user(user_id).await?;
    Ok(match organizations.as_slice() {
        [only] => Some(only.org_id),
        _ => None,
    })
}

/// Who delivers mail about `user_id`'s account, as [`sender_about`] says.
pub(crate) async fn mailer_of_account(
    state: &HekatekeyState,
    user_id: Uuid,
    settings: &EffectiveSettings,
) -> Result<Arc<dyn Mailer>, Error> {
    match sender_about(state, user_id).await? {
        Some(org_id) => mailer_of(state, org_id, settings).await,
        None => Ok(state.mailer(settings)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_masked_password_is_reused_only_for_the_same_basic_login() {
        let stored = json!({
            "host": "localhost", "port": "3025", "ssl": "false", "auth": "true",
            "user": "acme", "from": "id@acme.test"
        });
        let stored = stored.as_object().unwrap();
        let mut same = stored.clone();
        same.insert(PASSWORD.to_string(), json!(MASKED));
        assert!(same_basic_login(&same, stored));
        same.insert("from".to_string(), json!("other@acme.test"));
        assert!(!same_basic_login(&same, stored));
        same.insert("from".to_string(), json!("id@acme.test"));
        same.insert("authType".to_string(), json!("token"));
        assert!(!same_basic_login(&same, stored));
        same.insert("authType".to_string(), json!("BASIC"));
        assert!(same_basic_login(&same, stored));
    }

    fn of(smtp: Value, before: &Value) -> Result<Option<Change>, String> {
        let sealed = before.get(PASSWORD).map(|_| SealedPrivateKey {
            kek_id: String::new(),
            wrapped_dek: Vec::new(),
            dek_nonce: Vec::new(),
            ciphertext: Vec::new(),
            nonce: Vec::new(),
        });
        let current = before.as_object().map(|fields| RealmMailServer {
            fields: fields.clone(),
            password: sealed,
        });
        change(json!({ FIELD: smtp }).as_object().unwrap(), current)
    }

    #[test]
    fn a_kept_password_stays_only_where_it_was_meant_for() {
        let kept = json!({
            "host": "m", "from": "a@b.test", "auth": "true", "user": "u", "password": MASKED
        });
        assert!(of(kept.clone(), &kept).unwrap().is_none());
        for (name, value, accepted) in [
            ("from", "c@d.test", true),
            ("password", "new", true),
            ("host", "n", false),
            ("user", "v", false),
            ("password", "", false),
        ] {
            let mut smtp = kept.clone();
            smtp[name] = json!(value);
            let change = of(smtp.clone(), &kept);
            assert_eq!(change.is_ok(), accepted, "{name}");
            if let Ok(change) = change {
                let change = change.unwrap();
                let told = change.told().join(" ");
                assert_eq!(told.contains(PASSWORD), name == PASSWORD);
                let fields = Value::Object(change.fields).to_string();
                assert!(!fields.contains("new") && !told.contains("new"));
            }
            // With the password, any change is.
            if name != "password" {
                smtp["password"] = json!("again");
                assert!(of(smtp, &kept).unwrap().is_some());
            }
        }
        assert!(
            of(kept.clone(), &Value::Null).is_err(),
            "there is none kept"
        );
        let removed = of(json!({}), &kept).unwrap().unwrap();
        assert!(removed.fields.is_empty());
        assert!(of(json!({}), &Value::Null).unwrap().is_none());
        assert!(of(json!("m"), &Value::Null).is_err());
    }

    #[test]
    fn a_login_turned_off_is_forgotten() {
        let kept = json!({
            "host": "m", "from": "a@b.test", "auth": "true", "user": "u", "password": MASKED
        });
        let mut off = kept.clone();
        off["auth"] = json!("false");
        let change = of(off, &kept).unwrap().unwrap();
        assert!(matches!(change.password, Password::None));
        let left = json!({ "host": "m", "from": "a@b.test", "auth": "false" });
        assert_eq!(Value::Object(change.fields), left);
    }
}
