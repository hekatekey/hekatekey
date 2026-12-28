//! The shared Authorization Services scenarios on DynamoDB.

use std::sync::Arc;

use hekatekey_dynamodb::store::DynamoAuthorizationServicesStore;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::Stores;

mod support;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(AuthorizationServicesStores, Guard)> {
    let table = support::test_table().await?;
    let stores = Stores {
        ..support::stores(&table)
    };
    let stores = AuthorizationServicesStores {
        stores,
        authorization_services: Arc::new(DynamoAuthorizationServicesStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

hekatekey_storage_contract::authorization_services_contract!(open);
