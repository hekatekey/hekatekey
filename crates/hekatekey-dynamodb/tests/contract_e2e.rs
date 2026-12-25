//! The scenarios every storage backend must pass, on DynamoDB. See
//! `table_e2e.rs` for how to run them.

mod support;

use hekatekey_storage_contract::Stores;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(Stores, Guard)> {
    let table = support::test_table().await?;
    Some((support::stores(&table), Guard(table)))
}

hekatekey_storage_contract::identity_contract!(open);
