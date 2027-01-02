//! The shared RequiredActionStore scenarios on DynamoDB.

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoOidcStore, DynamoOrganizationStore, DynamoProvisioner, DynamoRequiredActionStore,
    DynamoScimStore,
};
use hekatekey_storage_contract::RequiredActionStores;

mod support;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(RequiredActionStores, Guard)> {
    let table = support::test_table().await?;
    let stores = RequiredActionStores {
        orgs: Arc::new(DynamoOrganizationStore::new(table.clone())),
        provisioner: Arc::new(DynamoProvisioner::new(table.clone())),
        scim: Arc::new(DynamoScimStore::new(table.clone())),
        required_actions: Arc::new(DynamoRequiredActionStore::new(table.clone())),
        oidc: Arc::new(DynamoOidcStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

hekatekey_storage_contract::required_action_contract!(open);
