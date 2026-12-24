use super::*;

#[test]
fn form_and_object_sources_read_alike() {
    let form = Source::Form(Params::parse(
        b"scope=openid&requested_expiry=120&resource=https://a&resource=https://b",
    ));
    assert_eq!(form.get("scope").unwrap().as_deref(), Some("openid"));
    assert_eq!(form.all("resource").len(), 2);
    assert_eq!(
        form.raw("requested_expiry"),
        Some(Value::String("120".into()))
    );
    let object = Source::Object(
        json!({"scope": "openid", "requested_expiry": 120, "resource": ["https://a"],
               "authorization_details": [{"type": "x"}]})
        .as_object()
        .unwrap()
        .clone(),
    );
    assert_eq!(
        object.get("requested_expiry").unwrap().as_deref(),
        Some("120")
    );
    assert_eq!(object.raw("requested_expiry"), Some(json!(120)));
    assert_eq!(object.all("resource"), vec!["https://a".to_string()]);
    assert!(object.raw("authorization_details").unwrap().is_array());
    assert!(Source::Form(Params::parse(b"scope=a&scope=b"))
        .get("scope")
        .is_err());
}
