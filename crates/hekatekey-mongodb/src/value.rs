//! Between documents and the types of the identity crate.

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{self, Binary, Bson, Document};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

use crate::db::micros;

/// The most values of an `$in` on Firestore.
pub(crate) const IN: usize = 30;

pub(crate) fn uuid(id: Uuid) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Uuid,
        bytes: id.as_bytes().to_vec(),
    })
}

pub(crate) fn bytes(bytes: &[u8]) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Generic,
        bytes: bytes.to_vec(),
    })
}

/// The date a document is deleted after, for its `ttl`.
pub(crate) fn date(at: DateTime<Utc>) -> bson::DateTime {
    bson::DateTime::from_millis(at.timestamp_millis())
}

/// As text: a member may have any name, and `$` and `.` mean something in the
/// name of a field.
pub(crate) fn json<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|e| Error::Internal(format!("storing as JSON: {e}")))
}

pub(crate) fn uuids(ids: impl IntoIterator<Item = Uuid>) -> Vec<Bson> {
    ids.into_iter().map(uuid).collect()
}

/// Reading a stored document. A field of another type is an error, never a
/// default.
pub(crate) trait Fields {
    fn field(&self, name: &str) -> Option<&Bson>;

    fn opt<T>(
        &self,
        name: &str,
        read: impl FnOnce(&Bson) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        match self.field(name) {
            None | Some(Bson::Null) => Ok(None),
            Some(value) => read(value).map(Some).ok_or_else(|| invalid(name)),
        }
    }

    fn opt_uuid(&self, name: &str) -> Result<Option<Uuid>, Error> {
        self.opt(name, as_uuid)
    }

    fn uuid(&self, name: &str) -> Result<Uuid, Error> {
        self.opt_uuid(name)?.ok_or_else(|| invalid(name))
    }

    fn opt_text(&self, name: &str) -> Result<Option<String>, Error> {
        self.opt(name, |value| value.as_str().map(str::to_string))
    }

    fn text(&self, name: &str) -> Result<String, Error> {
        self.opt_text(name)?.ok_or_else(|| invalid(name))
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, Error> {
        self.opt(name, |value| {
            let texts = value.as_array()?.iter();
            texts
                .map(|text| text.as_str().map(str::to_string))
                .collect()
        })?
        .ok_or_else(|| invalid(name))
    }

    fn bytes(&self, name: &str) -> Result<Vec<u8>, Error> {
        self.opt(name, |value| match value {
            Bson::Binary(binary) => Some(binary.bytes.clone()),
            _ => None,
        })?
        .ok_or_else(|| invalid(name))
    }

    fn opt_at(&self, name: &str) -> Result<Option<DateTime<Utc>>, Error> {
        self.opt(name, |value| {
            value.as_i64().and_then(DateTime::from_timestamp_micros)
        })
    }

    fn at(&self, name: &str) -> Result<DateTime<Utc>, Error> {
        self.opt_at(name)?.ok_or_else(|| invalid(name))
    }

    fn count(&self, name: &str) -> Result<u32, Error> {
        self.opt(name, |value| {
            value.as_i64().and_then(|count| u32::try_from(count).ok())
        })?
        .ok_or_else(|| invalid(name))
    }

    fn int(&self, name: &str) -> Result<i64, Error> {
        self.opt(name, Bson::as_i64)?.ok_or_else(|| invalid(name))
    }

    fn opt_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, Error> {
        self.opt(name, |value| serde_json::from_str(value.as_str()?).ok())
    }

    fn json<T: DeserializeOwned>(&self, name: &str) -> Result<T, Error> {
        self.opt_json(name)?.ok_or_else(|| invalid(name))
    }

    fn flag(&self, name: &str) -> Result<bool, Error> {
        self.opt(name, Bson::as_bool)?.ok_or_else(|| invalid(name))
    }
}

impl Fields for Document {
    fn field(&self, name: &str) -> Option<&Bson> {
        self.get(name)
    }
}

pub(crate) fn as_uuid(value: &Bson) -> Option<Uuid> {
    match value {
        Bson::Binary(Binary {
            subtype: BinarySubtype::Uuid,
            bytes,
        }) => Uuid::from_slice(bytes).ok(),
        _ => None,
    }
}

fn invalid(name: &str) -> Error {
    Error::Database(format!("a stored document has no valid {name:?}"))
}

/// Now, as a document can store it.
pub(crate) fn now() -> DateTime<Utc> {
    stored(Utc::now())
}

/// `at` without what a document would lose.
pub(crate) fn stored(at: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(micros(at)).unwrap_or(at)
}
