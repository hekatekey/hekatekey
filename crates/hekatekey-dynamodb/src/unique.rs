//! Uniqueness: a value is taken while an item named after it exists. That
//! item is written in the same transaction as its owner.

use hekatekey_core::Error;

use crate::item::Item;
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{Expr, Tx};

/// A value that at most one owner may have. `value` is compared as given:
/// the caller normalizes it (lowercases an email, for example).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unique<'a> {
    /// What kind of value, for example `EMAIL`.
    pub kind: &'a str,
    /// The value, with its scope first when unique only within one.
    pub value: &'a [&'a str],
}

impl Unique<'_> {
    pub(crate) fn key(&self) -> Key {
        Key::meta(format!("UNIQ#{}#{}", self.kind, hashed(self.value)))
    }

    /// Take the value for `owner`. The returned action's condition fails
    /// when it is taken.
    pub fn claim(&self, table: &Table, tx: &mut Tx, owner: &str) -> usize {
        let item = Item::new(self.key(), "unique").with("owner", owner);
        tx.put(table, item, Some(Expr::absent()))
    }

    /// Assert in `tx` that nobody currently owns this unique value.
    pub fn check_absent(&self, table: &Table, tx: &mut Tx) -> usize {
        tx.check(table, self.key(), Expr::absent())
    }

    /// Give the value up. The action's condition fails when `owner` does
    /// not have it.
    pub fn release(&self, table: &Table, tx: &mut Tx, owner: &str) -> usize {
        let owned = Expr::new("#owner = :owner")
            .name("#owner", "owner")
            .value(":owner", owner);
        tx.delete(table, self.key(), Some(owned))
    }

    /// Who has the value.
    pub async fn owner(&self, table: &Table) -> Result<Option<String>, Error> {
        match table.get(self.key()).await? {
            Some(item) => Ok(Some(item.str("owner")?.to_string())),
            None => Ok(None),
        }
    }
}
