//! Who keeps an account's password, and changing it there.
//!
//! A member of a directory has no password here, except in an `UNSYNCED`
//! directory once one was set: then it is the only one that works, since
//! the directory's is what it replaced.

use axum::http::StatusCode;
use hekatekey_core::Error;
use hekatekey_identity::ldap::client::{Bind, Change, DirectoryError, Entry};
use hekatekey_identity::ldap::config::{Directory, EditMode, Vendor};
use hekatekey_identity::ldap::mapper::{control_with_password, MapperKind};
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::org_store::User;
use uuid::Uuid;

use super::member::store;
use crate::auth::argon2_pool;
use crate::{internal_error, ApiError, HekatekeyState};

pub(crate) enum Keeper {
    /// This server.
    Here,
    /// The directory, which takes a new one.
    Directory(Box<Directory>, Link),
    /// The directory, which does not.
    ReadOnly,
}

/// The link of an account that comes from a directory.
pub(crate) async fn link_of(state: &HekatekeyState, user_id: Uuid) -> Result<Option<Link>, Error> {
    let Some(store) = &state.storage.directories else {
        return Ok(None);
    };
    match store.organization_of(user_id).await? {
        Some(org_id) => store.link_of(org_id, user_id).await,
        None => Ok(None),
    }
}

async fn directory_of(state: &HekatekeyState, link: &Link) -> Result<Directory, Error> {
    let components = store(state)?.components(link.org_id).await?;
    let stored = components
        .iter()
        .find(|stored| stored.component.id == link.component_id)
        .ok_or_else(|| Error::Internal("a member's directory is gone".into()))?;
    super::open(state, link.org_id, stored, &components)?
        .map_err(|e| Error::Internal(format!("directory {}: {e}", link.component_id)))
}

/// How the directory of a member, if they have one, may be changed.
pub(crate) async fn edit_mode(
    state: &HekatekeyState,
    user_id: Uuid,
) -> Result<Option<EditMode>, Error> {
    match link_of(state, user_id).await? {
        Some(link) => Ok(Some(directory_of(state, &link).await?.edit_mode)),
        None => Ok(None),
    }
}

/// Who takes `user_id`'s new password.
pub(crate) async fn keeper(state: &HekatekeyState, user_id: Uuid) -> Result<Keeper, ApiError> {
    let failed = |e| internal_error("reading where a password is kept", e);
    let Some(link) = link_of(state, user_id).await.map_err(failed)? else {
        return Ok(Keeper::Here);
    };
    let directory = directory_of(state, &link).await.map_err(failed)?;
    Ok(match directory.edit_mode {
        EditMode::ReadOnly => Keeper::ReadOnly,
        EditMode::Writable if !directory.enabled => Keeper::ReadOnly,
        EditMode::Writable => Keeper::Directory(Box::new(directory), link),
        EditMode::Unsynced => Keeper::Here,
    })
}

/// Whether the member's own password, set here, replaced the directory's.
pub(crate) async fn is_replaced(
    state: &HekatekeyState,
    directory: &Directory,
    user_id: Uuid,
) -> Result<bool, Error> {
    if directory.edit_mode != EditMode::Unsynced {
        return Ok(false);
    }
    match state.credentials.get_password_hash(user_id).await {
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether `password` is the signed-in `user`'s, wherever it is kept. The
/// caller applies the lockout.
pub(crate) async fn verify(
    state: &HekatekeyState,
    user: User,
    password: &str,
) -> Result<bool, ApiError> {
    let failed = |e| internal_error("reading where a password is kept", e);
    if let Some(link) = link_of(state, user.user_id).await.map_err(failed)? {
        let directory = directory_of(state, &link).await.map_err(failed)?;
        let replaced = is_replaced(state, &directory, user.user_id).await;
        if !replaced.map_err(failed)? {
            if !directory.enabled {
                return Ok(false);
            }
            let Some(entry) = entry_of(state, &directory, &link).await? else {
                return Ok(false);
            };
            let bind = state.ldap.bind(&directory, &entry.dn, password).await;
            return Ok(bind.map_err(|e| unavailable(&directory, &e))? == Bind::Accepted);
        }
    }
    let verified = argon2_pool::authenticate_password(&state.credentials, Some(user), password);
    Ok(verified.await.is_some())
}

/// The member's entry as it is now.
async fn entry_of(
    state: &HekatekeyState,
    directory: &Directory,
    link: &Link,
) -> Result<Option<Entry>, ApiError> {
    let found = state
        .ldap
        .search(directory, &directory.identified(&[&link.external_id]))
        .await
        .map_err(|e| unavailable(directory, &e))?;
    let mut found = found.into_iter();
    // An identifier two entries have identifies none.
    Ok(match (found.next(), found.next()) {
        (Some(entry), None) => {
            Some(entry).filter(|e| directory.external_id(e).as_ref() == Some(&link.external_id))
        }
        _ => None,
    })
}

pub(crate) fn unavailable(directory: &Directory, error: &DirectoryError) -> ApiError {
    log_unavailable(directory, error);
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "the organization's directory cannot be reached; try again later".to_string(),
    )
}

pub(crate) fn log_unavailable(directory: &Directory, error: &DirectoryError) {
    tracing::warn!(org_id = %directory.org_id, component_id = %directory.id, %error, "directory unavailable");
}

pub(crate) fn read_only() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "this password is kept in the organization's directory: change it there".to_string(),
    )
}

/// Set an account's password, already checked against the policy, where it
/// is kept.
pub(crate) async fn set(
    state: &HekatekeyState,
    user_id: Uuid,
    password: String,
) -> Result<(), ApiError> {
    match keeper(state, user_id).await? {
        Keeper::ReadOnly => Err(read_only()),
        Keeper::Directory(directory, link) => write(state, &directory, &link, &password).await,
        Keeper::Here => {
            let hash = argon2_pool::hash_password(password)
                .await
                .map_err(|e| internal_error("hashing a password", e))?;
            state
                .credentials
                .set_password_hash(user_id, &hash)
                .await
                .map_err(|e| internal_error("changing the password", e))
        }
    }
}

/// Write a new password to the directory.
pub(crate) async fn write(
    state: &HekatekeyState,
    directory: &Directory,
    link: &Link,
    password: &str,
) -> Result<(), ApiError> {
    let gone = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "the organization's directory no longer has this user".to_string(),
        )
    };
    let entry = entry_of(state, directory, link).await?.ok_or_else(gone)?;
    let result = if directory.password_modify {
        let ldap = &state.ldap;
        ldap.set_password(directory, &entry.dn, password).await
    } else {
        let change = if directory.vendor == Vendor::ActiveDirectory {
            Change::Replace("unicodePwd".into(), vec![unicode_password(password)])
        } else {
            Change::Replace("userPassword".into(), vec![password.as_bytes().to_vec()])
        };
        state.ldap.modify(directory, &entry.dn, &[change]).await
    };
    let result = match result {
        Ok(()) => {
            let changes = account_changes(directory, &entry);
            if changes.is_empty() {
                Ok(())
            } else {
                state.ldap.modify(directory, &entry.dn, &changes).await
            }
        }
        refused => refused,
    };
    result.map_err(|e| match e {
        // unwillingToPerform, constraintViolation: its password policy.
        DirectoryError::Result { code: 19 | 53, .. } => ApiError::new(
            StatusCode::BAD_REQUEST,
            "the organization's directory does not accept this password".to_string(),
        ),
        e => unavailable(directory, &e),
    })
}

/// Active Directory's password attribute: quoted, in UTF-16.
fn unicode_password(password: &str) -> Vec<u8> {
    format!("\"{password}\"")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// What Active Directory needs besides (`MSADUserAccountControlStorageMapper`):
/// the password does not have to be changed at the next sign-in. A disabled
/// account stays disabled.
fn account_changes(directory: &Directory, entry: &Entry) -> Vec<Change> {
    let account_control = directory
        .mappers
        .iter()
        .find_map(|mapper| match mapper.kind {
            MapperKind::AccountControl { lightweight } => Some(lightweight),
            _ => None,
        });
    let Some(lightweight) = account_control else {
        return Vec::new();
    };
    let mut changes = vec![Change::Replace("pwdLastSet".into(), vec![b"-1".to_vec()])];
    let control = entry
        .text("userAccountControl")
        .and_then(|control| control.parse::<i64>().ok())
        .filter(|_| !lightweight);
    if let Some(control) = control.filter(|control| control_with_password(*control) != *control) {
        let control = control_with_password(control).to_string();
        changes.push(Change::Replace(
            "userAccountControl".into(),
            vec![control.into_bytes()],
        ));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_directory_passwords_are_quoted_utf_16() {
        assert_eq!(unicode_password("aé"), b"\"\0a\0\xe9\0\"\0");
    }
}
