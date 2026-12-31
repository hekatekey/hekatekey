use std::fmt::{Display, Formatter};

use firestore::errors::FirestoreError;
use hekatekey_core::Error;

#[derive(Debug)]
pub enum DbError {
    Firestore(FirestoreError),
    Duplicate,
    Contention,
    Invalid(String),
}

impl Display for DbError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Firestore(error) => Display::fmt(error, f),
            Self::Duplicate => f.write_str("the document already exists"),
            Self::Contention => f.write_str("the transaction conflicted with another write"),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DbError {}

impl From<FirestoreError> for DbError {
    fn from(error: FirestoreError) -> Self {
        Self::Firestore(error)
    }
}

pub(crate) fn db_error(error: DbError) -> Error {
    Error::Database(error.to_string())
}

pub(crate) fn is_duplicate(error: &DbError) -> bool {
    matches!(
        error,
        DbError::Duplicate | DbError::Firestore(FirestoreError::DataConflictError(_))
    )
}

pub(crate) fn is_precondition_conflict(error: &FirestoreError) -> bool {
    match error {
        FirestoreError::DataConflictError(_) | FirestoreError::DataNotFoundError(_) => true,
        FirestoreError::DatabaseError(err) => {
            err.retry_possible
                || matches!(
                    err.public.code.as_str(),
                    "FailedPrecondition" | "Aborted" | "AlreadyExists" | "NotFound"
                )
        }
        _ => false,
    }
}

pub(crate) fn is_contention(error: &DbError) -> bool {
    match error {
        DbError::Contention | DbError::Duplicate => true,
        DbError::Firestore(FirestoreError::DataConflictError(_)) => true,
        DbError::Firestore(FirestoreError::DatabaseError(error)) => error.retry_possible,
        _ => false,
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> DbError {
    DbError::Invalid(message.into())
}
