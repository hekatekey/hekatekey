//! A table of its own for each test: see `table_e2e.rs`.

#![allow(dead_code)]

use std::sync::Arc;

use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region};
use hekatekey_dynamodb::schema::{self, TableOptions};
use hekatekey_dynamodb::store::*;
use hekatekey_dynamodb::{Client, Table};
use hekatekey_storage_contract::Stores;

pub const LOCAL: TableOptions = TableOptions {
    deletion_protection: false,
    point_in_time_recovery: false,
};

/// The endpoint that means the real service.
pub const AWS: &str = "aws";

pub fn unmade_table() -> Option<Table> {
    let endpoint = std::env::var("HEKATEKEY_TEST_DYNAMODB_ENDPOINT").ok()?;
    let config = aws_sdk_dynamodb::Config::builder().behavior_version(BehaviorVersion::latest());
    let config = if endpoint == AWS {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let session = std::env::var("AWS_SESSION_TOKEN").ok();
        let (id, secret) = (var("AWS_ACCESS_KEY_ID"), var("AWS_SECRET_ACCESS_KEY"));
        config
            .region(Region::new(var("AWS_REGION")))
            .credentials_provider(Credentials::new(id, secret, session, None, "test"))
    } else {
        config
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .endpoint_url(endpoint)
    };
    let config = config.build();
    let name = format!("hekatekey_test_{}", uuid::Uuid::new_v4().simple());
    Some(Table::new(Client::from_conf(config), name))
}

pub async fn test_table() -> Option<Table> {
    let table = unmade_table()?;
    schema::create(&table, LOCAL).await.expect("create table");
    Some(table)
}

/// Delete the table, waiting while a change to it is still in progress.
pub async fn drop_table(table: Table) {
    for _ in 0..60 {
        let delete = table.client().delete_table().table_name(table.name());
        if delete.send().await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    panic!("table {} is left behind", table.name());
}

pub fn stores(table: &Table) -> Stores {
    let table = || table.clone();
    Stores {
        orgs: Arc::new(DynamoOrganizationStore::new(table())),
        sessions: Arc::new(DynamoSessionStore::new(table())),
        credentials: Arc::new(DynamoCredentialStore::new(table())),
        invitations: Arc::new(DynamoInvitationStore::new(table())),
        provisioner: Arc::new(DynamoProvisioner::new(table())),
        password_resets: Arc::new(DynamoPasswordResetStore::new(table())),
        groups: Arc::new(DynamoGroupStore::new(table())),
        admin: Arc::new(DynamoAdminStore::new(table())),
        lockouts: Arc::new(DynamoLockoutStore::new(table())),
        rate_limits: Arc::new(DynamoRateLimitStore::new(table())),
        audit: Arc::new(DynamoAuditStore::new(table())),
        mfa: Arc::new(DynamoMfaStore::new(table())),
        mfa_challenges: Arc::new(DynamoMfaChallengeStore::new(table())),
        clients: Arc::new(DynamoClientStore::new(table())),
        agents: Arc::new(DynamoAgentStore::new(table())),
        signing_keys: Arc::new(DynamoSigningKeyStore::new(table())),
        refresh_tokens: Arc::new(DynamoRefreshTokenStore::new(table())),
        token_bindings: Arc::new(DynamoTokenBindingStore::new(table())),
        authorization: Arc::new(DynamoAuthorizationStore::new(table())),
        pushed_requests: Arc::new(DynamoPushedRequestStore::new(table())),
        device: Arc::new(DynamoDeviceAuthorizationStore::new(table())),
        backchannel: Arc::new(DynamoBackchannelStore::new(table())),
        oauth_clients: Arc::new(DynamoOAuthClientStore::new(table())),
        initial_access_tokens: Arc::new(DynamoInitialAccessTokenStore::new(table())),
        jwt_replay: Arc::new(DynamoJwtReplayStore::new(table())),
        federated_identities: Arc::new(DynamoFederatedIdentityStore::new(table())),
        subject_salt: Arc::new(DynamoSubjectSaltStore::new(table())),
        scim: Arc::new(DynamoScimStore::new(table())),
        ssf: Arc::new(DynamoSsfStore::new(table())),
        security_events: Arc::new(DynamoSecurityEventSink::new(table())),
    }
}
