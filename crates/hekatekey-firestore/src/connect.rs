use firestore::{FirestoreDb, FirestoreDbOptions};
use hekatekey_core::Error;

use crate::Db;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientOptions {
    pub project_id: String,
    pub database_id: String,
    pub max_connections: u32,
}

fn refused(message: impl Into<String>) -> Error {
    Error::bad_request(message)
}

pub async fn options(url: &str, max_connections: u32) -> Result<ClientOptions, Error> {
    let parsed = url::Url::parse(url)
        .map_err(|_| refused("the database URL is not a valid firestore:// URL"))?;
    if parsed.scheme() != "firestore"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(refused(
            "the database URL must be firestore://<project_id>/<database_id>",
        ));
    }
    let project_id = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| refused("the database URL must name a Google project"))?;
    let segments: Vec<_> = parsed
        .path_segments()
        .into_iter()
        .flatten()
        .filter(|segment| !segment.is_empty())
        .collect();
    let [database_id] = segments.as_slice() else {
        return Err(refused(
            "the database URL must name exactly one Firestore database ID",
        ));
    };
    if database_id.len() > 1500 {
        return Err(refused("the Firestore database ID is too long"));
    }
    Ok(ClientOptions {
        project_id: project_id.to_string(),
        database_id: (*database_id).to_string(),
        max_connections,
    })
}

pub async fn open(options: ClientOptions) -> Result<Db, Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let native = FirestoreDbOptions::new(options.project_id).with_database_id(options.database_id);
    let client = FirestoreDb::with_options(native)
        .await
        .map_err(|error| Error::Database(error.to_string()))?;
    Ok(Db::new(client))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_project_and_database() {
        let options = options("firestore://psefia-prod/hekatekey-dev-native", 8)
            .await
            .unwrap();
        assert_eq!(options.project_id, "psefia-prod");
        assert_eq!(options.database_id, "hekatekey-dev-native");
        assert_eq!(options.max_connections, 8);
    }

    #[tokio::test]
    async fn rejects_bad_urls_without_repeating_secrets() {
        for url in [
            "firestore://user:hunter2@project/database",
            "firestore://project/database?token=hunter2",
            "firestore://project",
            "firestore://project/a/b",
            "mongodb://project/database",
        ] {
            let message = options(url, 1).await.unwrap_err().to_string();
            assert!(!message.contains("hunter2"), "{url}: {message}");
        }
    }
}
