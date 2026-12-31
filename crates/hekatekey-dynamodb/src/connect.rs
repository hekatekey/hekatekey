//! Connecting to Amazon DynamoDB (or DynamoDB Local) from a `dynamodb://` URL.
//!
//! Supported URL shapes:
//!
//! - `dynamodb://<table>?region=<region>&endpoint_url=<url>`
//! - `dynamodb://<region>/<table>` (with optional `?endpoint_url=<url>`)
//! - `dynamodb://http://127.0.0.1:58000/<table>` (or `https://...`) for local
//!   or custom endpoints
//!
//! AWS credentials and default region follow the standard AWS SDK chain
//! (including Lambda execution-role environment variables). For local
//! endpoints (`endpoint_url` set with no AWS credentials in the environment),
//! static test credentials and a default `us-east-1` region are supplied so
//! DynamoDB Local works without extra AWS env vars.

use aws_config::BehaviorVersion;
use aws_sdk_dynamodb::config::{Credentials, Region};
use aws_sdk_dynamodb::Client;
use hekatekey_core::Error;
use url::Url;

use crate::schema::{self, TableOptions};
use crate::table::Table;

/// Parsed target from a `dynamodb://` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamoTarget {
    pub table_name: String,
    pub region: Option<String>,
    pub endpoint_url: Option<String>,
}

/// Parse a `dynamodb://` URL into a [`DynamoTarget`].
///
/// Errors never echo query strings or credentials.
pub fn parse_url(raw: &str) -> Result<DynamoTarget, Error> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("dynamodb://")
        .or_else(|| trimmed.strip_prefix("DYNAMODB://"))
        .ok_or_else(|| Error::invalid("database_url", "must start with `dynamodb://`"))?;
    if rest.is_empty() {
        return Err(Error::invalid(
            "database_url",
            "dynamodb:// URL must name a table",
        ));
    }

    // Form 1: `dynamodb://http(s)://host[:port]/table[?region=...]`
    if rest.starts_with("http://") || rest.starts_with("https://") {
        let inner = Url::parse(rest).map_err(|_| {
            Error::invalid(
                "database_url",
                "invalid endpoint URL inside `dynamodb://` URL",
            )
        })?;
        if !inner.username().is_empty() || inner.password().is_some() {
            return Err(Error::invalid(
                "database_url",
                "dynamodb:// URL must not embed credentials",
            ));
        }
        let host = inner.host_str().ok_or_else(|| {
            Error::invalid("database_url", "dynamodb:// endpoint URL has no host")
        })?;
        let table_name = inner.path().trim_matches('/').to_string();
        if table_name.is_empty() || table_name.contains('/') {
            return Err(Error::invalid(
                "database_url",
                "dynamodb:// endpoint URL must include `/<table_name>`",
            ));
        }
        let mut endpoint = format!("{}://{}", inner.scheme(), host);
        if let Some(port) = inner.port() {
            endpoint.push_str(&format!(":{port}"));
        }
        let mut region = None;
        for (k, v) in inner.query_pairs() {
            if k == "region" && !v.trim().is_empty() {
                region = Some(v.trim().to_string());
            }
        }
        return Ok(DynamoTarget {
            table_name,
            region,
            endpoint_url: Some(endpoint),
        });
    }

    // Form 2 & 3: `dynamodb://<table_name>[?region=...&endpoint_url=...]`
    //          or `dynamodb://<region>/<table_name>[?endpoint_url=...]`
    let parsed = Url::parse(trimmed)
        .map_err(|_| Error::invalid("database_url", "not a valid `dynamodb://` URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::invalid(
            "database_url",
            "dynamodb:// URL must not embed credentials",
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| Error::invalid("database_url", "dynamodb:// URL must name a table"))?;
    let path_table = parsed.path().trim_matches('/');

    let mut region = None;
    let mut endpoint_url = None;
    for (k, v) in parsed.query_pairs() {
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k.as_ref() {
            "region" => region = Some(v.to_string()),
            "endpoint_url" | "endpoint" => {
                let ep = Url::parse(v).map_err(|_| {
                    Error::invalid("database_url", "invalid `endpoint_url` query parameter")
                })?;
                if !matches!(ep.scheme(), "http" | "https") {
                    return Err(Error::invalid(
                        "database_url",
                        "`endpoint_url` must use http:// or https://",
                    ));
                }
                endpoint_url = Some(v.to_string());
            }
            _ => {}
        }
    }

    let table_name = if path_table.is_empty() {
        host.to_string()
    } else if !path_table.contains('/') {
        if region.is_none() {
            region = Some(host.to_string());
        }
        path_table.to_string()
    } else {
        return Err(Error::invalid(
            "database_url",
            "dynamodb:// URL path must contain only the table name",
        ));
    };

    Ok(DynamoTarget {
        table_name,
        region,
        endpoint_url,
    })
}

/// Open a [`Table`] from a parsed [`DynamoTarget`] using the AWS SDK default
/// configuration and credential chain.
pub async fn open_target(target: &DynamoTarget) -> Result<Table, Error> {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(region) = &target.region {
        loader = loader.region(Region::new(region.clone()));
    }
    if let Some(endpoint) = &target.endpoint_url {
        loader = loader.endpoint_url(endpoint);
        // Local DynamoDB endpoints do not validate IAM signatures, so fall back
        // to local credentials and region when none are present in the process.
        if std::env::var_os("AWS_ACCESS_KEY_ID").is_none() {
            loader = loader.credentials_provider(Credentials::new(
                "local",
                "local",
                None,
                None,
                "hekatekey-local",
            ));
        }
        if target.region.is_none() && std::env::var_os("AWS_REGION").is_none() {
            loader = loader.region(Region::new("us-east-1"));
        }
    }
    let sdk_config = loader.load().await;
    let client = Client::new(&sdk_config);
    Ok(Table::new(client, target.table_name.clone()))
}

/// Parse `url` and open a [`Table`]. Does not create or modify any table.
pub async fn open(url: &str) -> Result<Table, Error> {
    let target = parse_url(url)?;
    open_target(&target).await
}

/// Ensure the table exists and matches Hekatekey's schema: if missing, create
/// it with `options`; if present, verify its key schema, GSIs, and TTL.
pub async fn ensure_table(table: &Table, options: TableOptions) -> Result<(), Error> {
    match table
        .client()
        .describe_table()
        .table_name(table.name())
        .send()
        .await
    {
        Ok(_) => schema::check(table).await,
        Err(e)
            if e.as_service_error()
                .is_some_and(|se| se.is_resource_not_found_exception()) =>
        {
            schema::create(table, options).await
        }
        Err(e) => Err(crate::table::sdk_error("DescribeTable", e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_dynamodb_url_forms() {
        let a = parse_url("dynamodb://hekatekey?region=us-east-1").unwrap();
        assert_eq!(
            a,
            DynamoTarget {
                table_name: "hekatekey".into(),
                region: Some("us-east-1".into()),
                endpoint_url: None,
            }
        );

        let b = parse_url("dynamodb://us-west-2/hekatekey_prod").unwrap();
        assert_eq!(
            b,
            DynamoTarget {
                table_name: "hekatekey_prod".into(),
                region: Some("us-west-2".into()),
                endpoint_url: None,
            }
        );

        let c = parse_url("dynamodb://http://127.0.0.1:58000/hekatekey_local").unwrap();
        assert_eq!(
            c,
            DynamoTarget {
                table_name: "hekatekey_local".into(),
                region: None,
                endpoint_url: Some("http://127.0.0.1:58000".into()),
            }
        );

        let d =
            parse_url("dynamodb://hekatekey?region=eu-west-1&endpoint_url=http://127.0.0.1:8000")
                .unwrap();
        assert_eq!(
            d,
            DynamoTarget {
                table_name: "hekatekey".into(),
                region: Some("eu-west-1".into()),
                endpoint_url: Some("http://127.0.0.1:8000".into()),
            }
        );
    }

    #[test]
    fn rejects_malformed_or_credentialed_urls() {
        for bad in [
            "postgres://localhost/db",
            "dynamodb://",
            "dynamodb://user:secret@us-east-1/hekatekey",
            "dynamodb://http://user:secret@127.0.0.1:8000/hekatekey",
            "dynamodb://http://127.0.0.1:8000/",
            "dynamodb://us-east-1/a/b",
        ] {
            let err = parse_url(bad).unwrap_err().to_string();
            assert!(!err.contains("secret"), "{bad}: {err}");
        }
    }
}
