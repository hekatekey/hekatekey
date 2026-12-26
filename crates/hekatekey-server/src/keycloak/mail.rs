//! The mail server of a realm (its `smtpServer`): keeping it, and sending
//! through it.
//!
//! The fields are kept in the realm's document, the password apart and
//! sealed; in the document stands the mask it reads as. The host is an
//! address someone else than the operator of this process chose, so it is
//! reached under the rules of [`crate::outbound`].

use std::sync::Arc;

use hekatekey_core::Error;
use hekatekey_identity::mailer::Mailer;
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
    Keep,
    Set(String),
    Remove,
}

/// A mail server to keep instead of the one there is.
pub(crate) struct Change {
    fields: Map<String, Value>,
    password: Password,
}

/// What `body` changes about the mail server of the realm kept as
/// `document`; `None` when it repeats it or says nothing.
pub(crate) fn change(
    body: &Map<String, Value>,
    document: &Value,
) -> Result<Option<Change>, String> {
    let given = match body.get(FIELD) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(given)) => given,
        Some(_) => return Err(format!("{FIELD}: an object")),
    };
    let before = document.get(FIELD).and_then(Value::as_object).cloned();
    let before = before.unwrap_or_default();
    let server = SmtpServer::parse(given)?;
    let mut fields = match server {
        Some(_) => kept(given),
        None => Map::new(),
    };
    let password = match fields.get(PASSWORD).and_then(Value::as_str) {
        None => Password::Remove,
        Some(MASKED) if !before.contains_key(PASSWORD) => {
            return Err(format!(
                "{FIELD}.{PASSWORD}: `{MASKED}` stands for the one kept, and there is none"
            ));
        }
        Some(MASKED) if !same_login(&fields, &before) => {
            return Err(format!(
                "{FIELD}.{PASSWORD}: write it again, because the server, the user or the \
                 encryption changes"
            ));
        }
        Some(MASKED) => Password::Keep,
        Some(password) => Password::Set(password.to_string()),
    };
    let signs_in = server.is_some_and(|server| server.user.is_some());
    match password {
        Password::Remove if signs_in => {
            return Err(format!("{FIELD}.{PASSWORD}: required with `auth`"));
        }
        Password::Set(_) => {
            fields.insert(PASSWORD.to_string(), Value::from(MASKED));
        }
        _ if fields == before => return Ok(None),
        _ => {}
    }
    Ok(Some(Change { fields, password }))
}

/// Keep `change`.
pub(crate) async fn keep(
    state: &HekatekeyState,
    org_id: Uuid,
    change: Change,
) -> Result<(), Error> {
    let store = state.keycloak();
    let mut document = store.realm_document(org_id).await?;
    match change.password {
        Password::Keep => {}
        Password::Remove => store.set_realm_mail_password(org_id, None).await?,
        Password::Set(password) => {
            let sealed = state
                .tokens
                .seal_secret(&label(org_id), password.as_bytes())?;
            store.set_realm_mail_password(org_id, Some(&sealed)).await?;
        }
    }
    if let Some(document) = document.as_object_mut() {
        document.remove(FIELD);
        if !change.fields.is_empty() {
            document.insert(FIELD.to_string(), Value::Object(change.fields));
        }
    }
    store.set_realm_document(org_id, &document).await
}

/// The mailer of `org_id`'s own server, if it has one.
async fn own(state: &HekatekeyState, org_id: Uuid) -> Result<Option<SmtpMailer>, Error> {
    let Some(store) = state.storage.keycloak.as_deref() else {
        return Ok(None);
    };
    let failed = |why: String| Error::Internal(format!("the realm's mail server: {why}"));
    let document = store.realm_document(org_id).await?;
    let Some(fields) = document.get(FIELD).and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(server) = SmtpServer::parse(fields).map_err(failed)? else {
        return Ok(None);
    };
    let password = match &server.user {
        None => None,
        Some(_) => {
            let sealed = store.realm_mail_password(org_id).await?;
            let sealed = sealed.ok_or_else(|| failed("its password is missing".to_string()))?;
            let password = state.tokens.open_secret(&label(org_id), &sealed)?;
            Some(String::from_utf8_lossy(&password).into_owned())
        }
    };
    let address = state
        .outbound
        .smtp_address(&server.host, server.port, server.timeout)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let mailbox = |sender: Sender| crate::smtp::mailbox(sender.name, &sender.address);
    SmtpMailer::new(SmtpConfig {
        host: server.host,
        address: Some(address),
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
        timeout: server.timeout,
        trusted_cas: state.outbound.trusted_cas().to_vec(),
    })
    .map(Some)
    .map_err(failed)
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

/// Who delivers mail about `user_id`'s account, which is not one
/// organization's when several share it: a link that changes the password
/// opens the account in all of them, so none of their servers may see it.
pub(crate) async fn mailer_of_account(
    state: &HekatekeyState,
    user_id: Uuid,
    settings: &EffectiveSettings,
) -> Result<Arc<dyn Mailer>, Error> {
    let organizations = state.orgs.list_organizations_for_user(user_id).await?;
    match organizations.as_slice() {
        [only] => mailer_of(state, only.org_id, settings).await,
        _ => Ok(state.mailer(settings)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(smtp: Value, before: Value) -> Result<Option<Change>, String> {
        let body = json!({ FIELD: smtp });
        change(body.as_object().unwrap(), &json!({ FIELD: before }))
    }

    #[test]
    fn a_kept_password_stays_only_where_it_was_meant_for() {
        let kept = json!({
            "host": "m", "from": "a@b.test", "auth": "true", "user": "u", "password": MASKED
        });
        assert!(of(kept.clone(), kept.clone()).unwrap().is_none());
        for (name, value, accepted) in [
            ("from", "c@d.test", true),
            ("password", "new", true),
            ("host", "n", false),
            ("user", "v", false),
            ("password", "", false),
        ] {
            let mut smtp = kept.clone();
            smtp[name] = json!(value);
            let change = of(smtp.clone(), kept.clone());
            assert_eq!(change.is_ok(), accepted, "{name}");
            if let Ok(change) = change {
                let fields = Value::Object(change.unwrap().fields);
                assert!(!fields.to_string().contains("new"));
            }
            // With the password, any change is.
            if name != "password" {
                smtp["password"] = json!("again");
                assert!(of(smtp, kept.clone()).unwrap().is_some());
            }
        }
        assert!(of(kept.clone(), json!({})).is_err(), "there is none kept");
        let removed = of(json!({}), kept).unwrap().unwrap();
        assert!(removed.fields.is_empty());
        assert!(of(json!({}), json!({})).unwrap().is_none());
        assert!(of(json!("m"), json!({})).is_err());
    }
}
