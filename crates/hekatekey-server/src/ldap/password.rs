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
use tokio::sync::{MutexGuard, OwnedMutexGuard};
use uuid::Uuid;

use super::member::store;
use crate::auth::evidence::{self, Evidence};
use crate::auth::{argon2_pool, login_hardening, new_password};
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

/// Whether an account has its password, if any, on this server.
pub(crate) async fn is_kept_here(state: &HekatekeyState, user_id: Uuid) -> Result<bool, ApiError> {
    let kept_here = async {
        let Some(link) = link_of(state, user_id).await? else {
            return Ok(true);
        };
        is_replaced(state, &directory_of(state, &link).await?, user_id).await
    };
    kept_here
        .await
        .map_err(|e| internal_error("reading where a password is kept", e))
}

/// Held while a password is checked: see `auth::login_hardening::turn`.
pub(crate) enum Turn<'a> {
    Here(#[allow(dead_code)] MutexGuard<'a, ()>),
    Directory(#[allow(dead_code)] OwnedMutexGuard<()>),
}

/// Wait for the other checks of `user_id`'s password, before the lockout is
/// read and [`verify`] called.
pub(crate) async fn turn(state: &HekatekeyState, user_id: Uuid) -> Result<Turn<'_>, ApiError> {
    if !is_kept_here(state, user_id).await? {
        let link = link_of(state, user_id).await;
        let link = link.map_err(|e| internal_error("reading where a password is kept", e))?;
        if let Some(link) = link {
            let entry = (link.component_id, link.external_id);
            return Ok(Turn::Directory(
                login_hardening::turn_at_directory(state, link.org_id, entry).await,
            ));
        }
    }
    Ok(Turn::Here(login_hardening::turn(state, user_id).await))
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

/// Why a password was not set, or not for certain.
#[derive(Debug)]
pub(crate) struct NotSet {
    pub error: ApiError,
    /// Whether the old password surely still holds. Otherwise everyone who
    /// was signed in with it is signed out.
    pub unchanged: bool,
}

impl From<ApiError> for NotSet {
    fn from(error: ApiError) -> Self {
        NotSet {
            error,
            unchanged: true,
        }
    }
}

impl From<NotSet> for ApiError {
    fn from(not_set: NotSet) -> Self {
        not_set.error
    }
}

/// A password its own user changes: what entitles them to, and the session
/// they do it in, if there is one yet.
#[derive(Clone, Copy)]
pub(crate) struct Own {
    pub evidence: Evidence,
    pub session: Option<Uuid>,
}

/// Set an account's password, already checked against the policy, where it
/// is kept, for its user (`own`). Every sign-in in progress has ended then,
/// but for this one: the answer is its evidence from now on, `None` if
/// something else ended it meanwhile. The caller signs out who has to be.
pub(crate) async fn set(
    state: &HekatekeyState,
    user_id: Uuid,
    password: String,
    own: Own,
) -> Result<Option<Evidence>, NotSet> {
    let evidence = match keeper(state, user_id).await? {
        Keeper::ReadOnly => return Err(read_only().into()),
        Keeper::Directory(directory, link) => {
            write(state, &directory, &link, &password).await?;
            own.evidence
        }
        Keeper::Here => {
            let hash = argon2_pool::hash_password(password)
                .await
                .map_err(|e| internal_error("hashing a password", e))?;
            // Only the one the user knew, or that the link was for.
            let seen = own.evidence.password();
            if !new_password::store(state, user_id, &hash, seen).await? {
                return Err(evidence::ended().into());
            }
            let set_at = state.credentials.password_set_at(user_id).await;
            let stored = state.credentials.get_password_hash(user_id).await;
            // Another one took its place already: that is not ours.
            let ours = stored.is_ok_and(|stored| stored == hash);
            let set_at = set_at.ok().flatten().filter(|_| ours);
            own.evidence.with_password(set_at)
        }
    };
    let renewed = async {
        // Asked before the event of this change hides an earlier one.
        let held = evidence.holds(state, user_id, None).await?;
        let keep = own.session.filter(|_| held);
        let ended = state.sessions.end_sign_ins(user_id, None, keep).await;
        let ended = ended.map_err(|e| internal_error("ending sign-ins in progress", e))?;
        // Or since it was asked, just before this one.
        Ok(evidence.after_own(ended).filter(|_| held))
    };
    renewed.await.map_err(|error| NotSet {
        error,
        unchanged: false,
    })
}

/// Write a new password to the directory. The caller ends the sign-ins in
/// progress: nothing here says that it changed.
pub(crate) async fn write(
    state: &HekatekeyState,
    directory: &Directory,
    link: &Link,
    password: &str,
) -> Result<(), NotSet> {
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
    match result {
        Ok(()) => {}
        // unwillingToPerform, constraintViolation: its password policy.
        Err(DirectoryError::Result { code: 19 | 53, .. }) => {
            let message = "the organization's directory does not accept this password".to_string();
            return Err(ApiError::new(StatusCode::BAD_REQUEST, message).into());
        }
        Err(e @ DirectoryError::Unconfirmed) => {
            log_unavailable(directory, &e);
            sign_out_everywhere(state, link.user_id).await?;
            return Err(NotSet {
                error: ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "the organization's directory did not confirm the new password: it may \
                     hold already. Sign in with it, or with the old one"
                        .to_string(),
                ),
                unchanged: false,
            });
        }
        Err(e) => return Err(unavailable(directory, &e).into()),
    }
    let changes = account_changes(directory, &entry);
    if !changes.is_empty() {
        // The new password holds by now, whatever comes of this.
        if let Err(error) = state.ldap.modify(directory, &entry.dn, &changes).await {
            tracing::warn!(
                org_id = %link.org_id, component_id = link.component_id, user_id = %link.user_id,
                %error, "a password was changed, but not the account's control attributes"
            );
        }
    }
    Ok(())
}

async fn sign_out_everywhere(state: &HekatekeyState, user_id: Uuid) -> Result<(), NotSet> {
    let ended = async {
        let refresh = &state.tokens.refresh;
        refresh.revoke_families_for_user(user_id, None).await?;
        state.sessions.revoke_all_sessions_for_user(user_id).await
    };
    match ended.await {
        Ok(_) => Ok(()),
        Err(e) => Err(NotSet {
            error: internal_error("signing out after a password change", e),
            unchanged: false,
        }),
    }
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
