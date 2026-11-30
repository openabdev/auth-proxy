//! `best_effort` audit lines of whole hold flows, pinned against golden files (design 3.4).
//! Only the hold id, `duration_ms` and the mock upstream's port are normalized.

use super::*;
use crate::golden_tests::{assert_golden, normalize};

#[tokio::test]
async fn blocking_hold_approved_and_completed() {
    let mock = Mock::start().await;
    let t = Ht::new("golden-approve", &mock.up).await;
    let (p, _) = t.approved(t.post("/discord/hold/ok", "{}")).await;
    assert_eq!(p.status, 200);
    until("completed", || t.count("completed") == 1).await;
    assert_golden("flow-blocking-approved.jsonl", &normalize(&t.text()));
}

#[tokio::test]
async fn blocking_hold_denied() {
    let mock = Mock::start().await;
    let t = Ht::new("golden-deny", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    assert_eq!(t.app.hold.deny(&id, "alice"), DenyResult::Denied);
    let (p, _) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 423);
    assert_golden("flow-blocking-denied.jsonl", &normalize(&t.text()));
}

#[tokio::test]
async fn passthrough_refusals_write_a_deny_line() {
    let mock = Mock::start().await;
    let t = Ht::new("golden-refuse", &mock.up).await;
    let (p, _) = t
        .send(
            t.builder(&t.key, "GET", "/discord/nowhere")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(p.status.is_client_error());
    let (p, _) = t
        .send(
            t.builder("not-a-key", "POST", "/discord/hold/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(p.status.is_client_error());
    assert_golden("flow-passthrough-deny.jsonl", &normalize(&t.text()));
}

#[tokio::test]
async fn async_hold_approved_and_completed() {
    let mock = Mock::start().await;
    let t = Ht::with(
        "golden-async",
        &mock.up,
        Opts {
            route_extra: "hold_mode = \"async\"".to_string(),
            ..Opts::default()
        },
    )
    .await;
    let (p, b) = t.send(t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert_eq!(p.status, 202);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    let id = v["request_id"].as_str().unwrap().to_string();
    assert_eq!(t.held(1).await, id);
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    until("completed", || t.count("completed") == 1).await;
    assert_golden("flow-async-approved.jsonl", &normalize(&t.text()));
}
