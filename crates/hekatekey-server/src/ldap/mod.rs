//! LDAP and Active Directory user federation (the rules are
//! `hekatekey_identity::ldap`'s).
//!
//! An organization's directory answers for its users: they sign in with the
//! directory's password ([`sign_in`]), become members the first time or in a
//! synchronization ([`member`], [`sync`]), and stop being let in when the
//! directory has them no more. Such a sign-in holds in that organization
//! only, like an identity provider's (`crate::auth::federated`).

pub(crate) mod client;
pub(crate) mod connection;
pub(crate) mod member;
pub(crate) mod password;
pub(crate) mod sign_in;
pub(crate) mod sync;

use hekatekey_core::Error;
use hekatekey_identity::ldap::component::Component;
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::store::StoredComponent;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::HekatekeyState;

/// What a bind password is sealed for: it opens as nothing else.
pub(crate) fn secret_label(org_id: Uuid, component_id: &str) -> String {
    format!("ldap-bind:{org_id}:{component_id}")
}

/// The bind password of `stored`.
pub(crate) fn bind_password(
    state: &HekatekeyState,
    org_id: Uuid,
    stored: &StoredComponent,
) -> Result<Option<Zeroizing<String>>, Error> {
    let Some(sealed) = &stored.secret else {
        return Ok(None);
    };
    let label = secret_label(org_id, &stored.component.id);
    let opened = state.tokens.open_secret(&label, sealed)?;
    let text = std::str::from_utf8(&opened)
        .map_err(|_| Error::Internal("a bind password is not text".into()))?;
    Ok(Some(Zeroizing::new(text.to_string())))
}

/// The stored directory `stored`, ready to be asked. The inner error is a
/// setting that does not hold (any more).
pub(crate) fn open(
    state: &HekatekeyState,
    org_id: Uuid,
    stored: &StoredComponent,
    components: &[StoredComponent],
) -> Result<Result<Directory, String>, Error> {
    let password = bind_password(state, org_id, stored)?;
    let mappers: Vec<Component> = components
        .iter()
        .map(|stored| stored.component.clone())
        .collect();
    Ok(Directory::new(
        org_id,
        stored.revision,
        &stored.component,
        &mappers,
        password.as_ref(),
    ))
}

/// The organization's enabled directories, by priority. One that cannot be
/// used is an error: whose users those are cannot be told.
pub(crate) async fn directories(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Vec<Directory>, Error> {
    let Some(store) = &state.storage.directories else {
        return Ok(Vec::new());
    };
    let components = store.components(org_id).await?;
    let mut directories = Vec::new();
    for stored in &components {
        if !stored.component.is_directory() || is_disabled(&stored.component) {
            continue;
        }
        let directory = open(state, org_id, stored, &components)?;
        directories.push(
            directory
                .map_err(|e| Error::Internal(format!("directory {}: {e}", stored.component.id)))?,
        );
    }
    directories.sort_by(|a, b| (a.priority, &a.id).cmp(&(b.priority, &b.id)));
    Ok(directories)
}

pub(crate) fn is_disabled(component: &Component) -> bool {
    component.get("enabled").is_some() && !component.flag("enabled")
}
