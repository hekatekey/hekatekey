//! Database tests skip themselves on a machine without their backend. In CI
//! that would be a green run that tested nothing, so there it fails.

/// Whether the environment variable `name` is set to something.
fn is_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

#[test]
fn ci_provides_every_storage_backend() {
    if !is_set("CI") {
        return;
    }
    for name in [
        "HEKATEKEY_TEST_DATABASE_URL",
        "HEKATEKEY_TEST_DYNAMODB_ENDPOINT",
        "HEKATEKEY_TEST_MONGODB_URL",
    ] {
        assert!(is_set(name), "{name} is unset: its tests would be skipped");
    }
}
