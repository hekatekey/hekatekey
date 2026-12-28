//! The shared KeycloakStore scenarios on DynamoDB.

use hekatekey_storage_contract::Stores;

mod support;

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

hekatekey_storage_contract::keycloak_contract!(open);
