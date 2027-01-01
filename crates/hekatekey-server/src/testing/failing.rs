//! A storage port that fails when the test says so.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::rate_limit::RateLimitStore;
use hekatekey_identity::session::{NewSession, Session, SessionStore, SignInsEnded};
use uuid::Uuid;

/// Whether the method fails.
#[derive(Clone, Default)]
pub struct Switch(Arc<AtomicBool>);

impl Switch {
    pub fn set(&self, fails: bool) {
        self.0.store(fails, Ordering::SeqCst);
    }
}

/// `port`, whose `method`, one that reads or one that writes, fails as if
/// the database did while its [`Switch`] is on.
pub struct Failing<P: ?Sized> {
    port: Arc<P>,
    method: &'static str,
    fails: Switch,
}

impl<P: ?Sized> Failing<P> {
    /// The switch starts off.
    pub fn new(port: Arc<P>, method: &'static str) -> (Arc<Self>, Switch) {
        let fails = Switch::default();
        let failing = Failing {
            port,
            method,
            fails: fails.clone(),
        };
        (Arc::new(failing), fails)
    }

    fn check(&self, method: &str) -> Result<(), Error> {
        if method == self.method && self.fails.0.load(Ordering::SeqCst) {
            return Err(Error::Database(format!("{method} fails in this test")));
        }
        Ok(())
    }
}

/// Implements a port: the signatures of all its methods.
macro_rules! failing {
    ($port:ident { $(fn $method:ident($($argument:ident: $type:ty),*) -> $answer:ty;)* }) => {
        #[async_trait]
        impl $port for Failing<dyn $port> {
            $(async fn $method(&self, $($argument: $type),*) -> Result<$answer, Error> {
                self.check(stringify!($method))?;
                self.port.$method($($argument),*).await
            })*
        }
    };
}

failing!(RateLimitStore {
    fn hit(key: &str, start: DateTime<Utc>, end: DateTime<Utc>) -> u32;
    fn purge_expired(before: DateTime<Utc>) -> u64;
});

failing!(SessionStore {
    fn create_session(new: NewSession<'_>) -> Option<Session>;
    fn get_session(session_id: Uuid) -> Session;
    fn touch_session(session_id: Uuid, idle: Option<Duration>) -> ();
    fn revoke_session(session_id: Uuid) -> ();
    fn revoke_all_sessions_for_user(user_id: Uuid) -> u64;
    fn end_sign_ins(user_id: Uuid, org_id: Option<Uuid>) -> SignInsEnded;
    fn list_active_sessions_for_user(user_id: Uuid) -> Vec<Session>;
    fn set_session_notes(session_id: Uuid, notes: &BTreeMap<String, String>) -> ();
});
