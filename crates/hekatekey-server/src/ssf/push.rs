//! Push delivery (RFC 8935): one HTTP POST of a SET to a receiver's
//! endpoint.
//!
//! The endpoint URL is chosen by the receiver, so it is reached through
//! [`crate::outbound::Outbound`]: `https` only with a verified certificate,
//! no redirects, no special-use destination the operator did not allow. A
//! timeout covers the whole exchange, and at most [`MAX_RESPONSE_BYTES`] of
//! the response is read.
//!
//! The request is `POST` with `Content-Type: application/secevent+jwt`,
//! `Accept: application/json` and, when the receiver configured one, its
//! `authorization_header` as `Authorization` (SSF 1.0 §6.1.1).

use std::sync::Arc;
use std::time::Duration;

use hekatekey_identity::ssf::delivery::{classify_push_response, PushOutcome};
use hekatekey_identity::ssf::set::SET_MEDIA_TYPE;

use crate::outbound::{Outbound, OutboundError};

/// Most of a receiver's response read (an RFC 8935 error body is tiny).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024;

/// The push client for the current settings.
pub struct PushClient {
    outbound: Arc<Outbound>,
    timeout: Duration,
}

impl PushClient {
    pub fn new(outbound: Arc<Outbound>, timeout: Duration) -> Self {
        PushClient { outbound, timeout }
    }

    /// POST `set` to `url`. Never errors: every failure is an outcome.
    #[tracing::instrument(skip_all, name = "ssf.push.deliver")]
    pub async fn deliver(&self, url: &str, authorization: Option<&str>, set: &str) -> PushOutcome {
        let retry = |reason: &str| PushOutcome::Retry {
            reason: reason.to_string(),
            retry_after: None,
        };
        let exchange = async {
            let mut response = self
                .outbound
                .send(reqwest::Method::POST, url, |request| {
                    let request = request
                        .header(reqwest::header::CONTENT_TYPE, SET_MEDIA_TYPE)
                        .header(reqwest::header::ACCEPT, "application/json")
                        .body(set.to_string());
                    match authorization {
                        Some(value) => request.header(reqwest::header::AUTHORIZATION, value),
                        None => request,
                    }
                })
                .await?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                body.extend_from_slice(&chunk);
                if body.len() >= MAX_RESPONSE_BYTES {
                    body.truncate(MAX_RESPONSE_BYTES);
                    break;
                }
            }
            Ok::<_, OutboundError>((status, body, retry_after))
        };
        match tokio::time::timeout(self.timeout, exchange).await {
            Err(_) => retry("timed out"),
            Ok(Err(e @ OutboundError::NotHttps)) => PushOutcome::Rejected {
                reason: e.to_string(),
            },
            Ok(Err(e)) => retry(&e.to_string()),
            Ok(Ok((status, body, retry_after))) => {
                classify_push_response(status, &body, retry_after.as_deref())
            }
        }
    }
}
