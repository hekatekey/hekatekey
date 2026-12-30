//! `POST /admin/realms/{realm}/testSMTPConnection`.
//!
//! The JSON map is the server to try, not the one the realm keeps, except
//! the password `**********`, which is the one kept when the same basic
//! login is named again. The deprecated form body is not accepted.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::mailer::EmailMessage;
use serde_json::{Map, Value};

use super::{Admin, KcError, KcResult};
use crate::{HekatekeyState, Principal};

const TEST_SUBJECT: &str = "[KEYCLOAK] - SMTP test message";
const TEST_BODY: &str = "This is a test message";
const TEST_HTML: &str = "<p>This is a test message</p>";

/// `POST /admin/realms/{realm}/testSMTPConnection`.
pub(super) async fn test_connection(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Map<String, Value>>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let email = admin_email(&state, &admin).await?;
    let message = EmailMessage {
        to: email,
        subject: TEST_SUBJECT.to_string(),
        text_body: TEST_BODY.to_string(),
        html_body: Some(TEST_HTML.to_string()),
    };
    if let Err(why) = crate::keycloak::mail::send_test(&state, realm.org_id, &body, &message).await
    {
        tracing::error!(org_id = %realm.org_id, error = %why, "SMTP test failed");
        return Err(KcError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to send email",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_email(state: &HekatekeyState, admin: &Admin) -> KcResult<String> {
    let Principal::User { user_id, .. } = admin.principal else {
        return Err(no_email());
    };
    let user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| KcError::internal("reading the signed-in admin", e))?;
    user.email
        .filter(|email| !email.is_empty())
        .ok_or_else(no_email)
}

fn no_email() -> KcError {
    KcError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Logged in user does not have an e-mail.",
    )
}
