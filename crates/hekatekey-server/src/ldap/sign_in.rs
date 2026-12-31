//! Signing in with a name and a password in an organization that has
//! directories.
//!
//! A member who is not from a directory signs in with the password kept
//! here, and it is never sent anywhere. Anyone else is looked up in the
//! directories, and the password tried on the one entry found, by a bind
//! with its exact DN.
//!
//! **Nothing is revealed.** Whatever the name is, the same is done until a
//! password is right: one Argon2 verification, and in every directory the
//! same searches and one bind, with a random name and password where there
//! is no entry to try. While a directory does not answer, everyone who fails is
//! told that, not only its users.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::client::{Bind, DirectoryError, Entry};
use hekatekey_identity::ldap::config::{Directory, EditMode};
use hekatekey_identity::ldap::dn;
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::org_store::User;
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy};
use hekatekey_identity::scim::precis::user_name_key;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::member::{self, MemberError, Realm};
use super::password::{is_replaced, log_unavailable};
use crate::auth::argon2_pool::authenticate_password;
use crate::auth::evidence::{self, Evidence};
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
    /// The account before the password was checked.
    pub evidence: Evidence,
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
    let before = Before {
        began_at: evidence::begin(state).await?,
        known: match &known {
            Some(user) => Some((user.user_id, Evidence::of(state, user.user_id).await?)),
            None => None,
        },
    };
    let directories = match org {
        None => Ok(Vec::new()),
        Some(org) => super::directories(state, org).await,
    };
    let Some(org) = org.filter(|_| !directories.as_ref().is_ok_and(Vec::is_empty)) else {
        let user =
            login_hardening::check_password(state, name, known, org, password, client).await?;
        return match user {
            Some(user) => verified(state, client, before, user, None, false).await,
            None => Ok(Checked::Wrong),
        };
    };
    let directories = directories.unwrap_or_else(|e| {
        tracing::error!(org_id = %org, error = %e, "the organization's directories cannot be used");
        Vec::new()
    });
    Box::pin(
        Attempt {
            state,
            org,
            directories,
            client,
        }
        .run(name, known, before, password),
    )
    .await
}

/// Before any password was checked.
#[derive(Clone, Copy)]
struct Before {
    began_at: DateTime<Utc>,
    /// The account the name was thought to be. If it turns out to be another
    /// one, that is a directory's, and its password is not here.
    known: Option<(Uuid, Evidence)>,
}

/// `Wrong` for a password that was replaced while it was being checked.
async fn verified(
    state: &HekatekeyState,
    client: &ClientContext,
    before: Before,
    user: User,
    federated_org: Option<Uuid>,
    must_change: bool,
) -> Result<Checked, ApiError> {
    let known = before.known.filter(|(known, _)| *known == user.user_id);
    let evidence = match known {
        Some((_, evidence)) => evidence,
        None => match Evidence::since(state, user.user_id, before.began_at).await? {
            Some(evidence) => evidence,
            None => {
                evidence::record_ended(state, client, user.user_id, federated_org).await;
                return Ok(Checked::Wrong);
            }
        },
    };
    Ok(Checked::Verified(Box::new(Verified {
        user,
        federated_org,
        must_change,
        evidence,
    })))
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

/// Why someone whose password is right does not get in.
enum Refused {
    Because(&'static str),
    Unavailable,
}

fn storage(e: Error) -> ApiError {
    internal_error("signing in with a directory", e)
}

impl Attempt<'_> {
    async fn run(
        &self,
        name: &str,
        known: Option<User>,
        before: Before,
        password: &str,
    ) -> Result<Checked, ApiError> {
        let state = self.state;
        let read_at = Utc::now();
        let store = member::store(state).map_err(storage)?;
        let known_id = known.as_ref().map_or(Uuid::nil(), |user| user.user_id);
        // Not held while a directory is asked: other organizations' users
        // wait for the same ones.
        let turn = match &known {
            Some(user) => login_hardening::turn(state, user.user_id).await,
            None => login_hardening::turn(state, name.trim().to_lowercase()).await,
        };
        let mut locked = is_account_locked(state, known_id, Some(self.org)).await?;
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
        let right = authenticate_password(&state.credentials, account, password).await;
        if let (Some(user), false) = (right, locked) {
            let federated_org = link.map(|_| self.org);
            return verified(state, self.client, before, user, federated_org, false).await;
        }
        let ours = (kept_here && (member || replaced)) || (foreign && member);
        if ours && !locked {
            self.count(known_id).await;
        }
        drop(turn);

        // 2. The directories'. For a member whose password is kept here the
        // same is done, without the password.
        let (found, mut unavailable) = self.find(name, link.as_ref()).await;
        let entry = found
            .as_ref()
            .and_then(|(directory, entry)| Some((&directory.id, directory.external_id(entry)?)));
        let turn = match entry {
            Some(entry) => login_hardening::turn_at_directory(state, self.org, entry).await,
            None => login_hardening::turn_at_directory(state, self.org, name).await,
        };
        let mut candidate = None;
        if !ours && !locked {
            // Others may have been counted since the first look.
            candidate = self.unlocked(found, &mut locked).await?;
        }
        // The member's own password took the place of the directory's, and
        // they were not found here by this name.
        if let Some((directory, _, Some(link))) = &candidate {
            let replaced = is_replaced(state, directory, link.user_id).await;
            if replaced.map_err(storage)? {
                candidate = None;
            }
        }
        let tried = candidate.as_ref();
        let tried = tried.map(|(directory, entry, _)| (*directory, entry.dn.as_str()));
        let (answer, silent) = self.bind(tried, password).await;
        unavailable |= silent || self.directories.is_empty();
        let answered = answer.is_some();
        let entrys = candidate
            .as_ref()
            .and_then(|(.., link)| link.as_ref().map(|link| link.user_id));
        if let Some((directory, entry, _)) = &candidate {
            let must_change = answer == Some(Bind::MustChange);
            let writable = directory.edit_mode == EditMode::Writable;
            if answer == Some(Bind::Accepted) || (must_change && writable) {
                drop(turn);
                let refused = match self.member(directory, entry, read_at).await? {
                    Ok(user) => {
                        let org = Some(self.org);
                        return verified(state, self.client, before, user, org, must_change).await;
                    }
                    Err(refused) => refused,
                };
                let (reason, checked) = match refused {
                    Refused::Because(reason) => (reason, Checked::Wrong),
                    Refused::Unavailable => ("directory_unavailable", Checked::Unavailable),
                };
                self.failed(entrys, reason).await;
                return Ok(checked);
            }
            // Right too: no guess, and nothing to lock out for.
            if must_change {
                self.failed(entrys, "password_must_change").await;
                return Ok(Checked::Wrong);
            }
        }

        // 3. Wrong, or not known.
        let refused = candidate.is_some() && answered;
        let whose = entrys.or(known.map(|user| user.user_id));
        let failed = !ours && (refused || !unavailable);
        if let (Some(user_id), false, true) = (whose, locked, failed) {
            self.count(user_id).await;
        }
        let reason = match (locked, unavailable, whose) {
            (true, ..) => "locked",
            (_, true, _) => "directory_unavailable",
            (.., Some(_)) => "invalid_password",
            _ => "unknown_account",
        };
        self.failed(whose, reason).await;
        Ok(if unavailable {
            Checked::Unavailable
        } else {
            Checked::Wrong
        })
    }

    async fn count(&self, user_id: Uuid) {
        let (org, client) = (Some(self.org), self.client);
        record_credential_failure(self.state, user_id, org, FailedFactor::Password, client).await;
    }

    async fn failed(&self, whose: Option<Uuid>, reason: &str) {
        record(
            self.state,
            self.client
                .event(AuditEventType::LoginFailed)
                .org(self.org)
                .maybe_target_user(whose)
                .metadata(serde_json::json!({ "reason": reason })),
        )
        .await;
    }

    /// One bind in every directory: as `tried` in its own, as nobody in the
    /// others. What its own answered, and whether any did not.
    async fn bind(
        &self,
        tried: Option<(&Directory, &str)>,
        password: &str,
    ) -> (Option<Bind>, bool) {
        let binds = self.directories.iter().map(|directory| {
            let own = tried.filter(|(its, _)| its.id == directory.id);
            let nobody = Uuid::new_v4().to_string();
            let (dn, password) = match own {
                Some((_, dn)) => (dn.to_string(), password.to_string()),
                None => (
                    dn::child(&directory.username_attribute, &nobody, &directory.users_dn),
                    // An empty password is refused before it is sent.
                    if password.is_empty() {
                        String::new()
                    } else {
                        nobody
                    },
                ),
            };
            let password = Zeroizing::new(password);
            async move {
                let answer = self.state.ldap.bind(directory, &dn, &password).await;
                if let Err(e) = &answer {
                    log_unavailable(directory, e);
                }
                (own.is_some(), answer)
            }
        });
        let answers = join_all(binds).await;
        let silent = answers.iter().any(|(_, answer)| answer.is_err());
        let own = answers.into_iter().find(|(own, _)| *own);
        (own.and_then(|(_, answer)| answer.ok()), silent)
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
        // there. The others are asked for nobody, to take as long.
        let missing = link.filter(|_| picked.is_none());
        let identified = self.directories.iter().map(|directory| async move {
            let theirs = missing.filter(|link| link.component_id == directory.id);
            let nobody = Uuid::new_v4().simple().to_string();
            let id = theirs.map_or(nobody.as_str(), |link| &link.external_id);
            let search = directory.identified(&[id]);
            let found = self.state.ldap.search(directory, &search).await;
            (directory, theirs.is_some(), found)
        });
        for (directory, theirs, found) in join_all(identified).await {
            match found {
                Ok(entries) if theirs => picked = Some((directory, Ok(only(entries)))),
                Ok(_) => {}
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
        locked: &mut bool,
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
        *locked = match &link {
            Some(link) => is_account_locked(self.state, link.user_id, Some(self.org)).await?,
            // No account to lock yet: the attempts are counted all the same.
            None => {
                let lockout = login_hardening::policy_at(self.state, self.org).await?;
                let Some(lockout) = lockout else {
                    return Ok(Some((directory, entry, link)));
                };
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
        Ok((!*locked).then_some((directory, entry, link)))
    }

    /// The member an entry is, imported the first time.
    async fn member(
        &self,
        directory: &Directory,
        entry: &Entry,
        read_at: DateTime<Utc>,
    ) -> Result<Result<User, Refused>, ApiError> {
        let state = self.state;
        let mut realm = Realm::new(self.org);
        let mut applied = member::apply(state, directory, &mut realm, entry, read_at, None).await;
        if matches!(applied, Err(MemberError::NameTaken))
            && self.refresh_holder(directory, &mut realm, entry).await?
        {
            applied = member::apply(state, directory, &mut realm, entry, read_at, None).await;
        }
        let error = match applied {
            Ok((_, link)) if link.suspended => return Ok(Err(Refused::Because("disabled"))),
            Ok((_, link)) => {
                let user = state.orgs.get_user(link.user_id).await;
                return Ok(Ok(user.map_err(storage)?));
            }
            Err(MemberError::Storage(e)) => return Err(storage(e)),
            Err(error) => error,
        };
        tracing::warn!(
            org_id = %self.org, component_id = %directory.id, %error,
            "a directory's user cannot sign in"
        );
        Ok(Err(match error {
            // What the directory gives them is not known.
            MemberError::Directory(_) | MemberError::Mapper { .. } => Refused::Unavailable,
            MemberError::NameTaken => {
                let reported = member::report_name_taken(state, directory, entry).await;
                reported.map_err(storage)?;
                Refused::Because("user_name_taken")
            }
            _ => Refused::Because("directory_entry_unusable"),
        }))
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
        let read_at = Utc::now();
        let found = state.ldap.search(directory, &search).await;
        match found.map(only) {
            Ok(Found::One(theirs)) => Ok(member::apply(
                state, directory, realm, &theirs, read_at, None,
            )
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
