//! The shared DirectoryStore scenarios on DynamoDB.

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoDirectoryStore, DynamoGroupStore, DynamoOrganizationStore,
    DynamoScimStore,
};
use hekatekey_storage_contract::DirectoryStores;

mod support;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(DirectoryStores, Guard)> {
    let table = support::test_table().await?;
    let stores = DirectoryStores {
        orgs: Arc::new(DynamoOrganizationStore::new(table.clone())),
        directories: Arc::new(DynamoDirectoryStore::new(table.clone())),
        admin: Arc::new(DynamoAdminStore::new(table.clone())),
        groups: Arc::new(DynamoGroupStore::new(table.clone())),
        scim: Arc::new(DynamoScimStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

hekatekey_storage_contract::directory_contract!(open);
