//! `hekatekey mcp`: Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.

use std::process::ExitCode;
use std::time::Duration;

use hekatekey_mcp::{AuthMode, McpConfig};
use zeroize::Zeroizing;

use crate::cli::McpArgs;

pub async fn run_mcp(args: McpArgs) -> Result<ExitCode, String> {
    let config = resolve_config(args)?;
    hekatekey_mcp::run_stdio(config)
        .await
        .map_err(|e| format!("mcp server failed: {e}"))?;
    Ok(ExitCode::SUCCESS)
}

fn resolve_config(args: McpArgs) -> Result<McpConfig, String> {
    let url = args
        .url
        .or_else(|| env_non_empty("HEKATEKEY_URL"))
        .ok_or_else(|| {
            "missing server URL: pass `--url https://...` or set `HEKATEKEY_URL`".to_string()
        })?;

    let token = args
        .token
        .or_else(|| env_non_empty("HEKATEKEY_TOKEN"))
        .map(Zeroizing::new);
    let client_id = args
        .client_id
        .or_else(|| env_non_empty("HEKATEKEY_CLIENT_ID"));
    let client_secret = args
        .client_secret
        .or_else(|| env_non_empty("HEKATEKEY_CLIENT_SECRET"))
        .map(Zeroizing::new);
    let auth_realm = args
        .auth_realm
        .or_else(|| env_non_empty("HEKATEKEY_AUTH_REALM"))
        .unwrap_or_else(|| "master".to_string());

    let auth = match (token, client_id, client_secret) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(
                "specify either Bearer token (`HEKATEKEY_TOKEN`) or OAuth2 client credentials \
                 (`HEKATEKEY_CLIENT_ID` + `HEKATEKEY_CLIENT_SECRET`), not both"
                    .into(),
            );
        }
        (Some(token), None, None) => AuthMode::Bearer { token },
        (None, Some(client_id), Some(client_secret)) => AuthMode::ClientCredentials {
            client_id,
            client_secret,
            auth_realm,
        },
        (None, Some(_), None) | (None, None, Some(_)) => {
            return Err(
                "OAuth2 client_credentials requires both `HEKATEKEY_CLIENT_ID` and \
                 `HEKATEKEY_CLIENT_SECRET`"
                    .into(),
            );
        }
        (None, None, None) => AuthMode::None,
    };

    let read_only = args.read_only || parse_env_bool("HEKATEKEY_MCP_READ_ONLY")?;
    let allow_insecure_http =
        args.allow_insecure_http || parse_env_bool("HEKATEKEY_MCP_ALLOW_INSECURE_HTTP")?;
    let timeout_secs = match args.timeout_secs {
        Some(secs) => secs,
        None => match env_non_empty("HEKATEKEY_MCP_TIMEOUT_SECS") {
            Some(raw) => raw.parse::<u64>().map_err(|_| {
                "invalid `HEKATEKEY_MCP_TIMEOUT_SECS`: expected positive integer seconds"
                    .to_string()
            })?,
            None => 30,
        },
    };
    if !(1..=300).contains(&timeout_secs) {
        return Err("timeout must be between 1 and 300 seconds".into());
    }

    Ok(McpConfig {
        url,
        auth,
        read_only,
        allow_insecure_http,
        timeout: Duration::from_secs(timeout_secs),
    })
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_env_bool(name: &str) -> Result<bool, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "invalid `{name}`: value is not valid UTF-8 (expected true/false)"
        )),
        Ok(raw) => parse_bool_str(name, &raw),
    }
}

fn parse_bool_str(name: &str, raw: &str) -> Result<bool, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | "0" | "false" | "no" | "off" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        _ => Err(format!(
            "invalid `{name}` value `{}`: expected one of `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`",
            raw.trim()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_str_is_strict_and_fails_closed() {
        for truthy in ["1", "true", "TRUE", " yes ", "on", "ON"] {
            assert_eq!(parse_bool_str("HEKATEKEY_MCP_READ_ONLY", truthy), Ok(true));
        }
        for falsy in ["", "  ", "0", "false", "FALSE", "no", "off"] {
            assert_eq!(parse_bool_str("HEKATEKEY_MCP_READ_ONLY", falsy), Ok(false));
        }
        for invalid in ["enabled", "maybe", "2", "truthy", "y"] {
            let err = parse_bool_str("HEKATEKEY_MCP_READ_ONLY", invalid).unwrap_err();
            assert!(err.contains("HEKATEKEY_MCP_READ_ONLY"), "{err}");
        }
    }
}
