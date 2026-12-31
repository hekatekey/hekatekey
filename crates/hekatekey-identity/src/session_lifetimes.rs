//! How long an organization's sessions, and the refresh tokens in them,
//! last: Keycloak's `ssoSession*`, `clientSession*` and `offlineSession*`
//! lifetimes, with what each client may set for itself. Zero I/O.
//!
//! The rules are those of Keycloak's `SessionExpirationUtils`: a client's
//! own lifetime wins over the organization's for client sessions, which wins
//! over the session's; and nothing of an online session outlives it.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::refresh::{RefreshPolicy, RefreshRule};
use crate::session::{SessionLimits, SessionRule};

/// The absolute lifetime of offline access without a maximum.
pub const NO_OFFLINE_MAXIMUM: Duration = Duration::days(3650);

/// Lifetimes one client has of its own, in seconds. What is absent follows
/// the organization.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ClientLifetimes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_session_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_session_max_seconds: Option<i64>,
}

/// The longest session or refresh lifetime that can be set: ten years.
pub const MAX_LIFETIME_SECONDS: i64 = 315_360_000;

/// Keycloak `Constants.DEFAULT_SESSION_IDLE_TIMEOUT`. A realm that stores
/// no positive SSO idle, and a deployment with no idle of its own, uses
/// this. `SessionExpirationUtils.getSsoSessionIdleTimeout` does the same.
pub const KEYCLOAK_DEFAULT_SESSION_IDLE_SECONDS: i64 = 1800;

/// An access token lifetime that asks for as long as the session: it is the
/// longest the deployment gives, within the session.
pub const WHILE_SIGNED_IN: i64 = -1;

impl ClientLifetimes {
    /// The lifetimes of the client's sessions, by their setting's name.
    pub fn sessions(&self) -> [(&'static str, Option<i64>); 4] {
        [
            ("sessionIdleSeconds", self.session_idle_seconds),
            ("sessionMaxSeconds", self.session_max_seconds),
            (
                "offlineSessionIdleSeconds",
                self.offline_session_idle_seconds,
            ),
            ("offlineSessionMaxSeconds", self.offline_session_max_seconds),
        ]
    }

    /// Every problem with what changed since `before`, with an access token
    /// lasting at most `longest`, in an organization with `sessions`: what
    /// was in order when it was set does not stop another change.
    pub fn problems(
        &self,
        before: &ClientLifetimes,
        longest: Duration,
        sessions: &SessionLifetimes,
    ) -> Vec<String> {
        let longest = longest.num_seconds();
        let mut problems = Vec::new();
        if let Some(seconds) = self.access_token_seconds {
            let changed = before.access_token_seconds != Some(seconds);
            if changed && seconds != WHILE_SIGNED_IN && !(60..=longest).contains(&seconds) {
                problems.push(format!(
                    "accessTokenSeconds: from 60 to {longest}, the deployment's own access \
                     token lifetime, or -1 for that one"
                ));
            }
        }
        // The longest a session of the organization can be.
        let session = sessions.session(sessions.remembers(true));
        for ((name, value), (_, before)) in self.sessions().into_iter().zip(before.sessions()) {
            let Some(seconds) = value.filter(|_| value != before) else {
                continue;
            };
            let most = match name {
                "sessionIdleSeconds" => session.idle.unwrap_or(session.max).num_seconds(),
                "sessionMaxSeconds" => session.max.num_seconds(),
                _ => MAX_LIFETIME_SECONDS,
            };
            if !(1..=most).contains(&seconds) {
                problems.push(if most == MAX_LIFETIME_SECONDS {
                    format!("{name}: from 1 to {most}")
                } else {
                    format!("{name}: from 1 to {most}, the organization's own")
                });
            }
        }
        problems
    }

    /// The access token lifetime of this client under an organization's.
    /// One stored when the deployment allowed longer is capped at `longest`.
    pub fn access_token(&self, organization: Duration, longest: Duration) -> Duration {
        match self.access_token_seconds {
            None => organization.min(longest),
            Some(WHILE_SIGNED_IN) => longest,
            Some(seconds) => longest.min(Duration::seconds(seconds)),
        }
    }

    /// These with the access token lifetime in force.
    pub fn in_force(&self, longest: Duration) -> ClientLifetimes {
        let longest = longest.num_seconds();
        ClientLifetimes {
            access_token_seconds: self.access_token_seconds.map(|own| own.min(longest)),
            ..self.clone()
        }
    }
}

/// The lifetimes in force for one organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLifetimes {
    /// A session, from sign-in.
    pub max: Duration,
    /// A session without use; `None`: no idle limit.
    pub idle: Option<Duration>,
    /// Whether people may ask to be remembered. `None`: they are not asked,
    /// and every session outlives the browser window.
    pub remember_me: Option<bool>,
    /// Those of a remembered session, when longer.
    pub remember_me_max: Option<Duration>,
    pub remember_me_idle: Option<Duration>,
    /// A refresh token in a session; `None`: as long as the session.
    pub client_idle: Option<Duration>,
    pub client_max: Option<Duration>,
    /// The same in a remembered session.
    pub remembered_client_idle: Option<Duration>,
    pub remembered_client_max: Option<Duration>,
    /// Offline access; `offline_max` `None`: no maximum.
    pub offline_idle: Duration,
    pub offline_max: Option<Duration>,
    /// One client's offline access, within the above.
    pub client_offline_idle: Option<Duration>,
    pub client_offline_max: Option<Duration>,
}

impl SessionLifetimes {
    /// Sessions of `max`, refresh tokens under `refresh`.
    pub fn new(max: Duration, idle: Option<Duration>, refresh: RefreshPolicy) -> Self {
        SessionLifetimes {
            max,
            idle,
            remember_me: None,
            remember_me_max: None,
            remember_me_idle: None,
            client_idle: Some(refresh.idle_timeout),
            client_max: Some(refresh.absolute_lifetime),
            remembered_client_idle: Some(refresh.idle_timeout),
            remembered_client_max: Some(refresh.absolute_lifetime),
            offline_idle: refresh.idle_timeout,
            offline_max: Some(refresh.absolute_lifetime),
            client_offline_idle: None,
            client_offline_max: None,
        }
    }

    /// Whether a sign-in that asked for `asked` is remembered.
    pub fn remembers(&self, asked: bool) -> bool {
        asked && self.remember_me == Some(true)
    }

    /// The limits of a new session.
    pub fn session(&self, remember_me: bool) -> SessionLimits {
        let longer = |own: Duration, remembered: Option<Duration>| match remembered {
            Some(remembered) if remember_me => own.max(remembered),
            _ => own,
        };
        SessionLimits {
            max: longer(self.max, self.remember_me_max),
            idle: self.idle.map(|idle| longer(idle, self.remember_me_idle)),
            remember_me,
        }
    }

    /// The limits of a new session for someone who signed in at `signed_in`,
    /// perhaps in another organization's session: its end counts from then.
    /// `None`: that is too long ago for this organization.
    pub fn session_since(
        &self,
        remember_me: bool,
        signed_in: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Option<SessionLimits> {
        let limits = self.session(remember_me);
        let since = Duration::seconds((now - signed_in).num_seconds().max(0));
        let max = limits.max - since;
        (max > Duration::zero()).then_some(SessionLimits { max, ..limits })
    }

    /// What running sessions are judged by.
    pub fn rule(&self) -> SessionRule {
        SessionRule {
            regular: self.session(false),
            remembered: self.remembers(true).then(|| self.session(true)),
        }
    }

    /// What the refresh tokens of `client` are judged by; the arguments are
    /// [`Self::refresh`]'s.
    pub fn refresh_rule(
        &self,
        offline: bool,
        remember_me: bool,
        client: &ClientLifetimes,
    ) -> RefreshRule {
        RefreshRule {
            policy: self.refresh(offline, remember_me, client),
            session: self.rule(),
        }
    }

    /// How long the session's cookies stay in the browser; `None`: until
    /// its window closes.
    pub fn cookie(&self, remember_me: bool) -> Option<Duration> {
        (self.remember_me.is_none() || remember_me).then(|| self.session(remember_me).max)
    }

    /// The refresh tokens of `client` in a session. The caller ends an
    /// online family with its session, whatever this says.
    pub fn refresh(
        &self,
        offline: bool,
        remember_me: bool,
        client: &ClientLifetimes,
    ) -> RefreshPolicy {
        let seconds = |own: Option<i64>| own.map(Duration::seconds);
        if offline {
            let idle = seconds(client.offline_session_idle_seconds)
                .or(self.client_offline_idle)
                .unwrap_or(self.offline_idle)
                .min(self.offline_idle);
            let own = seconds(client.offline_session_max_seconds);
            let max = match (own, self.offline_max) {
                (Some(own), Some(max)) => own.min(max),
                (Some(own), None) => own,
                (None, Some(max)) => self.client_offline_max.map_or(max, |own| own.min(max)),
                (None, None) => NO_OFFLINE_MAXIMUM,
            };
            return RefreshPolicy {
                idle_timeout: idle,
                absolute_lifetime: max,
            };
        }
        let session = self.session(remember_me);
        let (client_idle, client_max) = if remember_me {
            (self.remembered_client_idle, self.remembered_client_max)
        } else {
            (self.client_idle, self.client_max)
        };
        RefreshPolicy {
            idle_timeout: seconds(client.session_idle_seconds)
                .or(client_idle)
                .or(session.idle)
                .unwrap_or(session.max),
            absolute_lifetime: seconds(client.session_max_seconds)
                .or(client_max)
                .unwrap_or(session.max),
        }
    }
}

/// An organization's lifetimes over the deployment's, in seconds: the
/// `sessions` of its settings. What is absent follows the deployment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LifetimeOverrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me_max_seconds: Option<i64>,
    /// `0`: as long as the session's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_idle_seconds: Option<i64>,
    /// `0`: as long as the session's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_idle_seconds: Option<i64>,
    /// `false`: offline access has no maximum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_max_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_offline_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_offline_max_seconds: Option<i64>,
}

impl LifetimeOverrides {
    /// Every problem, as (setting, message).
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let or_session = [
            ("clientIdleSeconds", self.client_idle_seconds),
            ("clientMaxSeconds", self.client_max_seconds),
        ];
        let own = [
            ("idleSeconds", self.idle_seconds),
            ("maxSeconds", self.max_seconds),
            ("rememberMeIdleSeconds", self.remember_me_idle_seconds),
            ("rememberMeMaxSeconds", self.remember_me_max_seconds),
            ("offlineIdleSeconds", self.offline_idle_seconds),
            ("offlineMaxSeconds", self.offline_max_seconds),
            ("clientOfflineIdleSeconds", self.client_offline_idle_seconds),
            ("clientOfflineMaxSeconds", self.client_offline_max_seconds),
        ];
        let outside = |fields: &[(&'static str, Option<i64>)], least: i64| {
            fields
                .iter()
                .filter(|(_, value)| {
                    value.is_some_and(|v| !(least..=MAX_LIFETIME_SECONDS).contains(&v))
                })
                .map(|(name, _)| (*name, format!("from {least} to {MAX_LIFETIME_SECONDS}")))
                .collect::<Vec<_>>()
        };
        let mut problems = outside(&or_session, 0);
        problems.extend(outside(&own, 1));
        problems
    }

    /// `deployment` with these over it.
    pub fn apply(&self, deployment: &SessionLifetimes) -> SessionLifetimes {
        let seconds = |own: Option<i64>| own.map(Duration::seconds);
        // An organization with a session lifetime of its own no longer has
        // the deployment's for the refresh tokens in it.
        let client = |own: Option<i64>, session: &[Option<i64>], inherited| match own {
            Some(0) => None,
            Some(own) => Some(Duration::seconds(own)),
            None if session.iter().any(Option::is_some) => None,
            None => inherited,
        };
        let (mut idle, max) = (self.idle_seconds, self.max_seconds);
        let (remembered_idle, remembered_max) =
            (self.remember_me_idle_seconds, self.remember_me_max_seconds);
        // No realm idle and no deployment idle: Keycloak's 30 minutes.
        // Preserve a strictly shorter deployment refresh idle so applying the
        // fallback never widens an operator-configured shorter refresh timeout.
        let fallback_idle = idle.is_none() && deployment.idle.is_none();
        if fallback_idle {
            idle = Some(KEYCLOAK_DEFAULT_SESSION_IDLE_SECONDS);
        }
        let default_cap = Duration::seconds(KEYCLOAK_DEFAULT_SESSION_IDLE_SECONDS);
        let client_idle = if fallback_idle && self.client_idle_seconds.is_none() {
            deployment.client_idle.filter(|d| *d < default_cap)
        } else {
            client(self.client_idle_seconds, &[idle], deployment.client_idle)
        };
        let remembered_client_idle =
            if fallback_idle && self.client_idle_seconds.is_none() && remembered_idle.is_none() {
                deployment
                    .remembered_client_idle
                    .filter(|d| *d < default_cap)
            } else {
                client(
                    self.client_idle_seconds,
                    &[idle, remembered_idle],
                    deployment.remembered_client_idle,
                )
            };
        SessionLifetimes {
            max: seconds(self.max_seconds).unwrap_or(deployment.max),
            idle: seconds(idle).or(deployment.idle),
            remember_me: self.remember_me.or(deployment.remember_me),
            remember_me_max: seconds(self.remember_me_max_seconds),
            remember_me_idle: seconds(self.remember_me_idle_seconds),
            client_idle,
            client_max: client(self.client_max_seconds, &[max], deployment.client_max),
            remembered_client_idle,
            remembered_client_max: client(
                self.client_max_seconds,
                &[max, remembered_max],
                deployment.remembered_client_max,
            ),
            offline_idle: seconds(self.offline_idle_seconds).unwrap_or(deployment.offline_idle),
            offline_max: match self.offline_max_enabled {
                Some(false) => None,
                _ => seconds(self.offline_max_seconds).or(deployment.offline_max),
            },
            client_offline_idle: seconds(self.client_offline_idle_seconds),
            client_offline_max: seconds(self.client_offline_max_seconds),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::minutes(1);

    fn lifetimes() -> SessionLifetimes {
        SessionLifetimes::new(
            MINUTE * 600,
            Some(MINUTE * 30),
            RefreshPolicy {
                idle_timeout: MINUTE * 60,
                absolute_lifetime: MINUTE * 900,
            },
        )
    }

    #[test]
    fn remembering_only_lengthens_and_only_when_offered() {
        let mut own = lifetimes();
        own.remember_me_max = Some(MINUTE * 6000);
        own.remember_me_idle = Some(MINUTE);
        assert!(!own.remembers(true));
        assert_eq!(own.cookie(false), Some(MINUTE * 600));
        own.remember_me = Some(true);
        assert!(own.remembers(true) && !own.remembers(false));
        assert_eq!(own.session(true).max, MINUTE * 6000);
        assert_eq!(own.session(true).idle, Some(MINUTE * 30));
        assert_eq!(own.session(false).max, MINUTE * 600);
        assert_eq!(own.cookie(true), Some(MINUTE * 6000));
        assert_eq!(own.cookie(false), None);
        own.remember_me = Some(false);
        assert_eq!(own.cookie(false), None);
    }

    #[test]
    fn an_online_client_session_is_the_clients_the_organizations_or_the_sessions() {
        let mut own = lifetimes();
        let all = ClientLifetimes::default();
        assert_eq!(own.refresh(false, false, &all).idle_timeout, MINUTE * 60);
        own.client_idle = None;
        own.client_max = None;
        let policy = own.refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, MINUTE * 30);
        assert_eq!(policy.absolute_lifetime, MINUTE * 600);
        let one = ClientLifetimes {
            session_idle_seconds: Some(120),
            session_max_seconds: Some(240),
            ..all
        };
        let policy = own.refresh(false, false, &one);
        assert_eq!(policy.idle_timeout, MINUTE * 2);
        assert_eq!(policy.absolute_lifetime, MINUTE * 4);
    }

    #[test]
    fn offline_access_keeps_within_the_organizations_and_may_have_no_maximum() {
        let mut own = lifetimes();
        let all = ClientLifetimes::default();
        let one = ClientLifetimes {
            offline_session_idle_seconds: Some(1_000_000),
            offline_session_max_seconds: Some(120),
            ..all.clone()
        };
        assert_eq!(own.refresh(true, false, &one).idle_timeout, MINUTE * 60);
        assert_eq!(own.refresh(true, false, &one).absolute_lifetime, MINUTE * 2);
        own.client_offline_max = Some(MINUTE * 5);
        assert_eq!(own.refresh(true, false, &all).absolute_lifetime, MINUTE * 5);
        own.offline_max = None;
        let unlimited = own.refresh(true, false, &all).absolute_lifetime;
        assert_eq!(unlimited, NO_OFFLINE_MAXIMUM);
        assert_eq!(own.refresh(true, false, &one).absolute_lifetime, MINUTE * 2);
    }

    #[test]
    fn an_organizations_session_lifetime_is_also_its_refresh_tokens() {
        let deployment = lifetimes();
        let all = ClientLifetimes::default();
        let none = LifetimeOverrides::default();
        assert_eq!(none.apply(&deployment), deployment);
        let mut own = LifetimeOverrides {
            idle_seconds: Some(7200),
            max_seconds: Some(9000),
            ..none
        };
        let policy = own.apply(&deployment).refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, Duration::seconds(7200));
        assert_eq!(policy.absolute_lifetime, Duration::seconds(9000));
        own.client_idle_seconds = Some(60);
        own.client_max_seconds = Some(0);
        let policy = own.apply(&deployment).refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, MINUTE);
        assert_eq!(policy.absolute_lifetime, Duration::seconds(9000));
        assert!(own.problems().is_empty());
        own.max_seconds = Some(0);
        own.client_max_seconds = Some(-1);
        let fields: Vec<&str> = own.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["clientMaxSeconds", "maxSeconds"]);
    }

    #[test]
    fn an_unset_idle_is_keycloaks_thirty_minutes() {
        let deployment =
            SessionLifetimes::new(Duration::hours(168), None, RefreshPolicy::default());
        let effective = LifetimeOverrides::default().apply(&deployment);
        assert_eq!(effective.idle, Some(Duration::seconds(1800)));
        assert_eq!(effective.max, Duration::hours(168));
        let policy = effective.refresh(false, false, &ClientLifetimes::default());
        assert_eq!(policy.idle_timeout, Duration::seconds(1800));
    }

    #[test]
    fn a_session_counts_from_the_sign_in_it_continues() {
        let own = lifetimes();
        let now = Utc::now();
        let since = |ago| own.session_since(false, now - ago, now);
        assert_eq!(since(Duration::zero()), Some(own.session(false)));
        let hour = MINUTE * 60;
        assert_eq!(since(hour).unwrap().max, own.max - hour);
        assert_eq!(since(hour).unwrap().idle, own.idle);
        assert_eq!(since(own.max), None);
        // A clock ahead of ours adds nothing.
        assert_eq!(since(-hour).unwrap().max, own.max);
    }

    #[test]
    fn a_remembered_sessions_refresh_tokens_last_with_it() {
        let deployment = lifetimes();
        let all = ClientLifetimes::default();
        let own = LifetimeOverrides {
            remember_me: Some(true),
            remember_me_idle_seconds: Some(90_000),
            remember_me_max_seconds: Some(900_000),
            ..LifetimeOverrides::default()
        };
        let policy = own.apply(&deployment).refresh(false, true, &all);
        assert_eq!(policy.idle_timeout, Duration::seconds(90_000));
        assert_eq!(policy.absolute_lifetime, Duration::seconds(900_000));
        let regular = own.apply(&deployment).refresh(false, false, &all);
        assert_eq!(regular, deployment.refresh(false, false, &all));
        // One set for clients is for both.
        let own = LifetimeOverrides {
            client_max_seconds: Some(120),
            ..own
        };
        let policy = own.apply(&deployment).refresh(false, true, &all);
        assert_eq!(policy.absolute_lifetime, MINUTE * 2);
    }

    #[test]
    fn a_clients_lifetime_is_judged_when_it_changes() {
        let sessions = lifetimes();
        let own = ClientLifetimes {
            access_token_seconds: Some(3600),
            session_idle_seconds: Some(1801),
            session_max_seconds: Some(36_001),
            offline_session_max_seconds: Some(1_000_000),
            ..ClientLifetimes::default()
        };
        let longest = MINUTE * 10;
        let none = ClientLifetimes::default();
        assert_eq!(own.problems(&none, longest, &sessions).len(), 3);
        assert!(own.problems(&own, longest, &sessions).is_empty());
        assert_eq!(own.in_force(longest).access_token_seconds, Some(600));
        // Where people are remembered, as long as a remembered session.
        let mut longer = sessions;
        longer.remember_me = Some(true);
        longer.remember_me_idle = Some(MINUTE * 60);
        longer.remember_me_max = Some(MINUTE * 6000);
        assert_eq!(own.problems(&none, longest, &longer).len(), 1);
    }

    #[test]
    fn a_clients_access_token_never_outlives_the_deployments() {
        let own = |seconds| ClientLifetimes {
            access_token_seconds: Some(seconds),
            ..ClientLifetimes::default()
        };
        let longest = MINUTE * 10;
        assert_eq!(own(300).access_token(MINUTE, longest), MINUTE * 5);
        assert_eq!(own(3600).access_token(MINUTE, longest), longest);
        let none = ClientLifetimes::default();
        assert_eq!(none.access_token(MINUTE, longest), MINUTE);
        let problems = |own: ClientLifetimes| own.problems(&none, longest, &lifetimes()).len();
        assert_eq!(problems(own(600)), 0);
        assert_eq!(problems(own(601)), 1);
        assert_eq!(problems(own(-2)), 1);
        // As long as the session: the longest there is.
        assert_eq!(problems(own(WHILE_SIGNED_IN)), 0);
        assert_eq!(own(WHILE_SIGNED_IN).access_token(MINUTE, longest), longest);
    }
}
