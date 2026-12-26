//! Signing in with a name and a password in an organization that has
//! directories.
//!
//! A member who is not from a directory signs in with the password kept
//! here, and it is never sent anywhere. Anyone else is looked up in the
//! directories, and the password tried on the one entry found, by a bind
//! with its exact DN.
//!
//! **Nothing is revealed.** Whatever the name is, the same is done until a
//! password is right: one Argon2 verification, the same searches in every
//! directory, and one bind, with a random name and password where there is
//! no entry to try. While a directory does not answer, everyone who fails is
//! told that, not only its users.

use axum::http::StatusCode;
use chrono::Utc;
use futures_util::future::join_all;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::client::{Bind, DirectoryError, Entry};
use hekatekey_identity::ldap::config::{Directory, EditMode};
use hekatekey_identity::ldap::dn;
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::org_store::User;
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy};
use hekatekey_identity::scim::precis::user_name_key;
use uuid::Uuid;

use super::member::{self, MemberError, Realm};
use super::password::{is_replaced, log_unavailable};
use crate::auth::argon2_pool::authenticate_password;
use crate::auth::login_hardening::{
    self, is_account_locked, record, record_credential_failure, ClientContext,
};
use crate::{internal_error, ApiError, HekatekeyState};

/// A password that is right.
#[derive(Debug)]
pub(crate) struct Verified {
    pub user: User,
    /// The organization whose directory vouched for the user, and the only
    /// one the sign-in holds in.
    pub federated_org: Option<Uuid>,
    /// The directory wants a new password first.
    pub must_change: bool,
}

pub(crate) enum Checked {
    Verified(Box<Verified>),
    Wrong,
    /// A directory did not answer, so nobody can say.
    Unavailable,
}

/// The password half of a sign-in with `name` in `org` (`None`: anywhere),
/// which is `known`'s here (`auth::sign_in_name`).
pub(crate) async fn check(
    state: &HekatekeyState,
    org: Option<Uuid>,
    name: &str,
    known: Option<User>,
    password: &str,
    client: &ClientContext,
) -> Result<Checked, ApiError> {
    let (org, directories) = match org {
        None => (Uuid::nil(), Ok(Vec::new())),
        Some(org) => (org, super::directories(state, org).await),
    };
    if directories.as_ref().is_ok_and(Vec::is_empty) {
        let user = login_hardening::check_password(state, known, password, client).await?;
        return Ok(user.map_or(Checked::Wrong, |user| {
            Checked::Verified(Box::new(Verified {
                user,
                federated_org: None,
                must_change: false,
            }))
        }));
    }
    let directories = directories.unwrap_or_else(|e| {
        tracing::error!(org_id = %org, error = %e, "the organization's directories cannot be used");
        Vec::new()
    });
    Attempt {
        state,
        org,
        directories,
        client,
    }
    .run(name, known, password)
    .await
}

struct Attempt<'a> {
    state: &'a HekatekeyState,
    org: Uuid,
    /// None at all: they cannot be used.
    directories: Vec<Directory>,
    client: &'a ClientContext,
}

/// What a directory has under a name.
enum Found {
    Nobody,
    One(Entry),
    /// Several entries: none of them.
    Ambiguous,
}

fn storage(e: Error) -> ApiError {
    internal_error("signing in with a directory", e)
}

impl Attempt<'_> {
    async fn run(
        &self,
        name: &str,
        known: Option<User>,
        password: &str,
    ) -> Result<Checked, ApiError> {
        let state = self.state;
        let store = member::store(state).map_err(storage)?;
        let known_id = known.as_ref().map_or(Uuid::nil(), |user| user.user_id);
        let locked = is_account_locked(state, known_id).await?;
        let link = store.link_of(self.org, known_id).await.map_err(storage)?;
        // From another organization's directory: not signed in to here.
        let foreign = store.organization_of(known_id).await.map_err(storage)?;
        let foreign = foreign.is_some_and(|org| org != self.org);
        let member = match state.orgs.get_membership(self.org, known_id).await {
            Ok(_) => true,
            Err(e) if e.is_not_found() => false,
            Err(e) => return Err(storage(e)),
        };
        let replaced = match &link {
            Some(link) => match self.directory(&link.component_id) {
                Some(directory) => is_replaced(state, directory, known_id)
                    .await
                    .map_err(storage)?,
                None => false,
            },
            None => false,
        };

        // 1. The password kept here.
        let kept_here = known.is_some() && !foreign && (link.is_none() || replaced);
        let account = known.clone().filter(|_| kept_here);
        let verified = authenticate_password(&state.credentials, account, password).await;
        if let (Some(user), false) = (verified, locked) {
            return Ok(Checked::Verified(Box::new(Verified {
                user,
                federated_org: link.map(|_| self.org),
                must_change: false,
            })));
        }

        // 2. The directories'. For a member whose password is kept here the
        // same is done, without the password.
        let ours = (kept_here && (member || replaced)) || (foreign && member);
        let (found, mut unavailable) = self.find(name, link.as_ref()).await;
        let candidate = if ours || locked {
            None
        } else {
            self.unlocked(found).await?
        };
        let (directory, dn, decoy, entry) = match &candidate {
            Some((directory, entry, link)) => (
                Some(*directory),
                entry.dn.clone(),
                None,
                Some((entry, link)),
            ),
            None => {
                let nobody = Uuid::new_v4().to_string();
                let directory = self.directories.first();
                let dn = directory.map(|d| dn::child(&d.username_attribute, &nobody, &d.users_dn));
                (directory, dn.unwrap_or_default(), Some(nobody), None)
            }
        };
        let mut answered = false;
        let answer = match directory {
            None => {
                unavailable = true;
                Bind::Refused
            }
            Some(directory) => {
                // An empty password stays one, which is refused here.
                let password = match &decoy {
                    Some(nobody) if !password.is_empty() => nobody,
                    _ => password,
                };
                match state.ldap.bind(directory, &dn, password).await {
                    Ok(answer) => {
                        answered = true;
                        answer
                    }
                    Err(e) => {
                        log_unavailable(directory, &e);
                        unavailable = true;
                        Bind::Refused
                    }
                }
            }
        };
        if let (Some(directory), Some((entry, _))) = (directory, &entry) {
            let must_change = answer == Bind::MustChange;
            if answer == Bind::Accepted
                || (must_change && directory.edit_mode == EditMode::Writable)
            {
                match self.member(directory, entry).await? {
                    Some(user) => {
                        return Ok(Checked::Verified(Box::new(Verified {
                            user,
                            federated_org: Some(self.org),
                            must_change,
                        })))
                    }
                    None => return Ok(Checked::Wrong),
                }
            }
        }

        // 3. Wrong, or not known.
        let refused = entry.is_some() && answered;
        let entrys = entry.and_then(|(_, link)| link.as_ref().map(|link| link.user_id));
        let whose = entrys.or(known.map(|user| user.user_id));
        let failed = ours || refused || !unavailable;
        if let (Some(user_id), false, true) = (whose, locked, failed) {
            record_credential_failure(state, user_id, Some(self.org), self.client).await;
        }
        let reason = match (locked, unavailable, whose) {
            (true, ..) => "locked",
            (_, true, _) => "directory_unavailable",
            (.., Some(_)) => "invalid_password",
            _ => "unknown_account",
        };
        record(
            state,
            self.client
                .event(AuditEventType::LoginFailed)
                .org(self.org)
                .maybe_target_user(whose)
                .metadata(serde_json::json!({ "reason": reason })),
        )
        .await;
        Ok(if unavailable {
            Checked::Unavailable
        } else {
            Checked::Wrong
        })
    }

    fn directory(&self, id: &str) -> Option<&Directory> {
        self.directories.iter().find(|directory| directory.id == id)
    }

    /// The entry to try, and whether a directory that could have had it did
    /// not answer.
    async fn find(&self, name: &str, link: Option<&Link>) -> (Option<(&Directory, Entry)>, bool) {
        let settings = self.state.org_settings(self.org).await;
        let by_email = settings.is_ok_and(|settings| settings.login_with_email_allowed);
        let look_up = |directory| async move {
            let found = self.look_up(directory, name, by_email).await;
            (directory, found)
        };
        let answers = join_all(self.directories.iter().map(look_up)).await;
        let mut unavailable = false;
        let mut picked = None;
        for (directory, found) in answers {
            if let Err(e) = &found {
                log_unavailable(directory, e);
                unavailable = true;
            }
            // A member is their own directory's; a new name is the first's
            // that has it, which one that is silent might be.
            let decides = link.is_none_or(|link| link.component_id == directory.id);
            if decides && picked.is_none() && !matches!(found, Ok(Found::Nobody)) {
                picked = Some((directory, found));
            }
        }
        // A member whose name is new in the directory, or no longer theirs
        // there. Asked for nobody otherwise, to take as long.
        let missing = link.filter(|_| picked.is_none());
        let nobody = Uuid::new_v4().simple().to_string();
        // Their directory may be disabled.
        let theirs = missing.and_then(|link| Some((link, self.directory(&link.component_id)?)));
        let (id, asked) = match theirs {
            Some((link, directory)) => (&link.external_id, Some(directory)),
            None => (&nobody, self.directories.first()),
        };
        if let Some(directory) = asked {
            let search = directory.identified(&[id]);
            match self.state.ldap.search(directory, &search).await {
                Ok(entries) => {
                    if theirs.is_some() {
                        picked = Some((directory, Ok(only(entries))));
                    }
                }
                Err(e) => {
                    log_unavailable(directory, &e);
                    unavailable = true;
                }
            }
        }
        match picked {
            Some((directory, Ok(Found::One(entry)))) => (Some((directory, entry)), unavailable),
            _ => (None, unavailable),
        }
    }

    async fn look_up(
        &self,
        directory: &Directory,
        name: &str,
        by_email: bool,
    ) -> Result<Found, DirectoryError> {
        // Every search is made, whatever the first finds.
        let mut answer = Found::Nobody;
        for search in directory.named(name, by_email) {
            let found = match self.state.ldap.search(directory, &search).await {
                Err(DirectoryError::TooMany) => Found::Ambiguous,
                found => only(found?),
            };
            if matches!(answer, Found::Nobody) {
                answer = found;
            }
        }
        Ok(answer)
    }

    /// The entry with its member, if any, unless there were too many wrong
    /// passwords for it.
    async fn unlocked<'d>(
        &self,
        found: Option<(&'d Directory, Entry)>,
    ) -> Result<Option<(&'d Directory, Entry, Option<Link>)>, ApiError> {
        let Some((directory, entry)) = found else {
            return Ok(None);
        };
        let Some(id) = directory.external_id(&entry) else {
            return Ok(None);
        };
        let store = member::store(self.state).map_err(storage)?;
        let ids = [id];
        let link = store.links(self.org, &directory.id, &ids).await;
        let link = link.map_err(storage)?.pop();
        let locked = match &link {
            Some(link) => is_account_locked(self.state, link.user_id).await?,
            // No account to lock yet: the attempts are counted all the same.
            None => {
                let settings = self.state.global_settings().await?;
                let lockout = settings.hardening.lockout;
                let policy = RateLimitPolicy {
                    max_requests: lockout.max_failed_attempts,
                    window: lockout.lockout_duration,
                };
                let key = format!("ldap:{}:{}:{}", self.org, directory.id, ids[0]);
                let limits = &self.state.hardening.rate_limits;
                let decision = check_rate_limit(limits.as_ref(), &key, &policy, Utc::now()).await;
                let refused = |e| {
                    tracing::error!(error = %e, "rate limiter unavailable; refusing the sign-in");
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "sign-in is temporarily unavailable; try again shortly".to_string(),
                    )
                };
                !decision.map_err(refused)?.allowed
            }
        };
        Ok((!locked).then_some((directory, entry, link)))
    }

    /// The member an entry is, imported the first time.
    async fn member(&self, directory: &Directory, entry: &Entry) -> Result<Option<User>, ApiError> {
        let state = self.state;
        let mut realm = Realm::load(state, self.org).await.map_err(storage)?;
        let mut applied = member::apply(state, directory, &mut realm, entry).await;
        if matches!(applied, Err(MemberError::NameTaken))
            && self.refresh_holder(directory, &mut realm, entry).await?
        {
            applied = member::apply(state, directory, &mut realm, entry).await;
        }
        let refused = |error: MemberError| {
            tracing::warn!(
                org_id = %self.org, component_id = %directory.id, %error,
                "a directory's user cannot sign in"
            );
        };
        match applied {
            Ok((_, link)) if link.suspended => {
                refused(MemberError::Disabled);
                Ok(None)
            }
            Ok((_, link)) => Ok(Some(
                state.orgs.get_user(link.user_id).await.map_err(storage)?,
            )),
            Err(MemberError::Storage(e)) => Err(storage(e)),
            Err(MemberError::Directory(e)) => Err(super::password::unavailable(directory, &e)),
            Err(e) => {
                refused(e);
                Ok(None)
            }
        }
    }

    /// Bring whoever has the entry's name here up to date, if they are the
    /// directory's too: it may have given the name to someone else.
    async fn refresh_holder(
        &self,
        directory: &Directory,
        realm: &mut Realm,
        entry: &Entry,
    ) -> Result<bool, ApiError> {
        let state = self.state;
        let name = entry.text(&directory.username_attribute);
        let Some(key) = name.and_then(user_name_key) else {
            return Ok(false);
        };
        let scim = &state.storage.scim;
        let holder = scim.member_named(self.org, &key, false).await;
        let Some(holder) = holder.map_err(storage)? else {
            return Ok(false);
        };
        let store = member::store(state).map_err(storage)?;
        let link = store.link_of(self.org, holder).await.map_err(storage)?;
        let Some(link) = link.filter(|link| link.component_id == directory.id) else {
            return Ok(false);
        };
        let search = directory.identified(&[&link.external_id]);
        let found = state.ldap.search(directory, &search).await;
        match found.map(only) {
            Ok(Found::One(theirs)) => Ok(member::apply(state, directory, realm, &theirs)
                .await
                .is_ok()),
            _ => Ok(false),
        }
    }
}

fn only(entries: Vec<Entry>) -> Found {
    let mut entries = entries.into_iter();
    match (entries.next(), entries.next()) {
        (None, _) => Found::Nobody,
        (Some(entry), None) => Found::One(entry),
        _ => Found::Ambiguous,
    }
}
