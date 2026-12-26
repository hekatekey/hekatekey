//! Background server workers exit cleanly when their shutdown future resolves.

use std::time::Duration;

use hekatekey_server::testing::{isolated_pool, spawn};
use serde_json::json;
use tokio::sync::watch;

#[tokio::test(flavor = "multi_thread")]
async fn all_background_workers_exit_cleanly_on_shutdown() {
    let Some((pool, db)) = isolated_pool("worker_shutdown").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (tx, rx) = watch::channel(false);
    let signal = || {
        let mut rx = rx.clone();
        async move {
            if !*rx.borrow() {
                let _ = rx.changed().await;
            }
        }
    };

    let handles = [
        app.state.spawn_ssf_worker_with_shutdown(signal()),
        app.state.spawn_logout_worker_with_shutdown(signal()),
        app.state.spawn_signing_key_worker_with_shutdown(signal()),
        app.state.spawn_directory_worker_with_shutdown(signal()),
        app.state.spawn_ciba_worker_with_shutdown(signal()),
    ];

    // Give each worker a brief moment to enter its loop, then signal shutdown.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = tx.send(true);

    for handle in handles {
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("worker did not exit before timeout")
            .expect("worker task panicked");
    }
    db.cleanup().await;
}
