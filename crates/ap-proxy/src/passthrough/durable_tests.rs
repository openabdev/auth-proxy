//! `audit.mode = "fail_closed"` on the hold path, both admission paths, over the in-memory
//! backend (`docs/design/durable-audit.md` 3.2, 4.2, section 10 tests 4 to 6). Nothing here
//! touches a disk: the seam backend injects every fault.

use super::*;
use crate::durable::fault::{MemFs, Release, SyncAct};
use crate::durable::{DurableSink, Params};
use serde_json::Value;

fn dparams() -> Params {
    Params {
        channel_capacity: 64,
        write_timeout: Duration::from_millis(1500),
        retry: Duration::from_millis(50),
        max_record_bytes: 4096,
        max_total_bytes: 1 << 30,
        group_commit: false,
        group_commit_max_ms: 5,
        max_segment_bytes: 67_108_864,
        shutdown_grace: Duration::from_millis(500),
        ready_writes: 3,
        ready_after: Duration::from_millis(200),
    }
}

fn start_sink(fs: &MemFs, p: Params) -> Arc<DurableSink> {
    DurableSink::start(Box::new(fs.clone()), p, Arc::new(|_| {})).expect("sink starts")
}

/// A fixture over the seam backend. `async_mode` selects the route's hold mode.
struct Dt {
    t: Ht,
    fs: MemFs,
    sink: Arc<DurableSink>,
}

impl Dt {
    async fn new(tag: &str, up: &Upstream, async_mode: bool) -> Dt {
        Self::with(tag, up, async_mode, dparams(), Opts::default()).await
    }

    async fn with(tag: &str, up: &Upstream, async_mode: bool, p: Params, mut o: Opts) -> Dt {
        let fs = MemFs::new();
        let sink = start_sink(&fs, p);
        o.durable = Some(Arc::clone(&sink));
        if async_mode {
            o.route_extra = ASYNC_MODE.to_string();
        }
        Dt {
            t: Ht::with(tag, up, o).await,
            fs,
            sink,
        }
    }

    fn records(&self) -> Vec<Value> {
        self.fs.records()
    }

    fn kinds(&self) -> Vec<String> {
        self.records()
            .iter()
            .map(|v| v["kind"].as_str().unwrap_or("?").to_string())
            .collect()
    }

    fn count(&self, kind: &str) -> usize {
        self.kinds().iter().filter(|k| *k == kind).count()
    }

    /// The id of the `n`th (1-based) durable `held` record, once it exists.
    async fn held(&self, n: usize) -> String {
        for _ in 0..250 {
            let ids: Vec<String> = self
                .records()
                .iter()
                .filter(|v| v["kind"] == "held")
                .filter_map(|v| v["request_id"].as_str().map(str::to_string))
                .collect();
            if ids.len() >= n {
                return ids[n - 1].clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("durable hold {n} never appeared: {:?}", self.kinds());
    }

    /// Poll `token` until its status is `status`.
    async fn poll_until(&self, token: &str, status: &str) -> Value {
        for _ in 0..250 {
            let req = Request::builder()
                .method("GET")
                .uri(format!("/poll/{token}"))
                .header("host", AUTH)
                .body(Body::empty())
                .unwrap();
            let (p, b) = self.t.send(req).await.unwrap();
            assert_eq!(p.status, 200);
            let v: Value = serde_json::from_slice(&b).unwrap();
            if v["status"] == status {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("poll never reached {status}");
    }

    /// Wait until a record of `kind` exists (non-waiting records are written by the writer).
    async fn has(&self, kind: &str, n: usize) {
        for _ in 0..250 {
            if self.count(kind) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no {kind} x{n}: {:?}", self.kinds());
    }
}

/// A hold record that belongs to no request of the test, to drive the sink by itself.
fn side_record(transition: &'static str) -> crate::durable::record::Record {
    crate::durable::record::Record::from_hold(&ap_core::audit::HoldRec {
        request_id: "00000000000000000000000000000000".into(),
        identity: "side".into(),
        route: None,
        method: "POST".into(),
        path: "/side".into(),
        digest: None,
        transition,
        approver: None,
        code: None,
        status: None,
        duration_ms: 0,
        auth_present: false,
        upstream: None,
        policy_generation: None,
    })
    .unwrap()
}

const ASYNC_MODE: &str = "hold_mode = \"async\"";

fn unavailable(p: &http::response::Parts, b: &Bytes) -> bool {
    p.headers.get("content-type").map(|v| v.as_bytes()) == Some(&b"application/json"[..])
        && p.status == 503
        && decision(p) == "unavailable"
        && &b[..] == br#"{"ap_decision":"unavailable","code":"audit_unavailable"}"#
}

// ---------------------------------------------------------------- failed `held` (both paths)

#[tokio::test]
async fn a_failed_held_write_refuses_with_the_exact_wire_and_leaves_nothing_behind() {
    for async_mode in [false, true] {
        let raw = Raw::start().await;
        let n = MockNotifier::new(false);
        let o = Opts {
            notifier: Some(Arc::clone(&n)),
            ..Opts::default()
        };
        let mut p = dparams();
        p.retry = Duration::from_secs(3600);
        let d = Dt::with("durable-held-fails", &raw.up, async_mode, p, o).await;
        d.fs.script_sync([SyncAct::Err(libc::EIO)]);
        let (p, b) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
        // The same 503 on both paths, and on the async path no 202 and no poll token.
        assert!(unavailable(&p, &b), "async={async_mode}: {p:?} {b:?}");
        assert_eq!(d.t.app.hold.pending_len(), 0);
        assert_eq!(d.t.app.hold.reserved_len(), 0);
        assert_eq!(d.t.app.polls.pending_len(), 0, "no poll token");
        assert!(n.calls().is_empty(), "no notification");
        assert_eq!(raw.accepted.load(Ordering::SeqCst), 0, "no connection");
        assert_eq!(raw.bytes.load(Ordering::SeqCst), 0, "no request byte");
        d.t.assert_clean();
    }
}

#[tokio::test]
async fn a_refused_held_write_starts_no_cooldown_and_the_next_request_is_held() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let mut o = Opts::default();
        o.limits.cooldown = Duration::from_secs(30);
        let d = Dt::with("durable-no-cooldown", &mock.up, async_mode, dparams(), o).await;
        d.fs.script_sync([SyncAct::Err(libc::EIO)]);
        let (p, b) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
        assert!(unavailable(&p, &b));
        // The sink recovers by itself (new segment, `gap`), then the next request is held.
        until("recovered", || {
            d.sink.health() == crate::durable::Health::Healthy
        })
        .await;
        let h = d.t.spawn(d.t.post("/discord/hold/ok", "{}"));
        // The failed write left an unacknowledged `held` line in the file; the new one is second.
        let id = d.held(2).await;
        until("entry visible", || {
            d.t.app.hold.state(&id) == Some(State::Pending)
        })
        .await;
        d.t.app.hold.drain_pending();
        h.await.unwrap().ok();
    }
}

// ---------------------------------------------------------------- held is durable first

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_is_durable_before_the_entry_is_visible_or_announced() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let n = MockNotifier::new(false);
        let o = Opts {
            notifier: Some(Arc::clone(&n)),
            ..Opts::default()
        };
        let d = Dt::with("durable-held-first", &mock.up, async_mode, dparams(), o).await;
        d.fs.script_sync([SyncAct::Block]);
        let h = d.t.spawn(d.t.post("/discord/hold/ok", "{}"));
        until("the sync of held", || d.fs.blocked() == 1).await;
        // The write waits: a reservation exists and nothing else does.
        assert_eq!(d.t.app.hold.reserved_len(), 1);
        assert_eq!(d.t.app.hold.pending_len(), 0);
        assert!(d.t.app.hold.list().is_empty());
        assert_eq!(d.t.app.polls.pending_len(), 0);
        assert!(n.calls().is_empty());
        d.fs.release(Release::Ok);
        let id = d.held(1).await;
        until("entry visible", || {
            d.t.app.hold.state(&id) == Some(State::Pending)
        })
        .await;
        calls_reach(&n, 1).await;
        assert_eq!(d.t.app.hold.reserved_len(), 0);
        d.t.app.hold.drain_pending();
        h.await.unwrap().ok();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_table_stays_responsive_while_held_waits_on_a_blocked_sink() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let d = Dt::new("durable-responsive", &mock.up, async_mode).await;
        // One entry is already held.
        let h1 = d.t.spawn(d.t.post("/discord/hold/ok", r#"{"n":1}"#));
        let id1 = d.held(1).await;
        until("first pending", || {
            d.t.app.hold.state(&id1) == Some(State::Pending)
        })
        .await;
        // The second request's `held` write blocks in the sync.
        d.fs.script_sync([SyncAct::Block]);
        let h2 = d.t.spawn(d.t.post("/discord/hold/ok", r#"{"n":2}"#));
        until("sync blocked", || d.fs.blocked() == 1).await;
        // The table lock is free: list, view, deny of another id, a third admission's reserve
        // and drop_all all answer at once, none of them waits for the sink.
        let table = Arc::clone(&d.t.app.hold);
        let probe = tokio::task::spawn_blocking(move || {
            let t0 = Instant::now();
            assert_eq!(table.list().len(), 1);
            assert!(table.view("nope").is_none());
            assert_eq!(table.deny("nope", "a"), DenyResult::NotFound);
            assert_eq!(table.reserved_len(), 1);
            t0.elapsed()
        });
        let took = tokio::time::timeout(Duration::from_secs(1), probe)
            .await
            .expect("the table answered while held waited")
            .unwrap();
        assert!(took < Duration::from_millis(200), "{took:?}");
        // A human deny of the held entry completes too.
        assert_eq!(d.t.app.hold.deny(&id1, "alice"), DenyResult::Denied);
        let (p, _) = h1.await.unwrap().unwrap_or_else(|_| panic!("h1"));
        if !async_mode {
            assert_eq!(p.status, 423);
        }
        d.fs.release(Release::Ok);
        d.t.app.hold.drain_pending();
        h2.await.unwrap().ok();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_handler_releases_its_reservation_and_writes_nothing_more() {
    let mock = Mock::start().await;
    let d = Dt::new("durable-cancel", &mock.up, false).await;
    d.fs.script_sync([SyncAct::Block]);
    let h = d.t.spawn(d.t.post("/discord/hold/ok", "{}"));
    until("sync blocked", || d.fs.blocked() == 1).await;
    assert_eq!(d.t.app.hold.reserved_len(), 1);
    // The client goes away while `held` waits.
    h.abort();
    let _ = h.await;
    until("reservation released", || d.t.app.hold.reserved_len() == 0).await;
    assert_eq!(d.t.app.hold.pending_len(), 0);
    d.fs.release(Release::Ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_between_persist_and_commit_rolls_back_with_abandoned() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let n = MockNotifier::new(false);
        let o = Opts {
            notifier: Some(Arc::clone(&n)),
            ..Opts::default()
        };
        let d = Dt::with("durable-rollback", &mock.up, async_mode, dparams(), o).await;
        d.fs.script_sync([SyncAct::Block]);
        let h = d.t.spawn(d.t.post("/discord/hold/ok", "{}"));
        until("sync blocked", || d.fs.blocked() == 1).await;
        // Shutdown comes while `held` is being persisted.
        assert_eq!(
            d.t.app.hold.drain_pending(),
            0,
            "the reservation is not drained"
        );
        d.fs.release(Release::Ok);
        let (p, b) = h.await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_u16(), decision(&p), code(&b)),
            (503, "unavailable".into(), "shutdown".into())
        );
        // `held` is durable, then a terminal `abandoned` follows it, so a reader sees a held
        // request that was never sent.
        d.has("abandoned", 1).await;
        let k = d.kinds();
        let held_at = k.iter().position(|x| x == "held").unwrap();
        let ab_at = k.iter().position(|x| x == "abandoned").unwrap();
        assert!(held_at < ab_at, "{k:?}");
        assert_eq!(d.t.app.hold.pending_len(), 0);
        assert_eq!(d.t.app.hold.reserved_len(), 0);
        assert!(n.calls().is_empty(), "no notification");
        assert_eq!(d.count("forward_started"), 0);
    }
}

#[tokio::test]
async fn an_async_cap_refusal_is_decided_before_held_so_no_held_and_no_abandoned() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.max_per_identity = 1;
    let d = Dt::with("durable-async-cap", &mock.up, true, dparams(), o).await;
    let (p, _) =
        d.t.send(d.t.post("/discord/hold/ok", r#"{"n":1}"#))
            .await
            .unwrap();
    assert_eq!(p.status, 202);
    let (p, b) =
        d.t.send(d.t.post("/discord/hold/ok", r#"{"n":2}"#))
            .await
            .unwrap();
    assert_eq!(
        (p.status.as_u16(), code(&b)),
        (503, "identity_cap".to_string())
    );
    assert_eq!(d.count("held"), 1, "the refused request wrote no held");
    assert_eq!(d.count("abandoned"), 0);
    d.t.app.hold.drain_pending();
}

#[tokio::test]
async fn an_admission_refusal_puts_its_deny_in_the_file_on_both_paths() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let mut o = Opts::default();
        o.limits.max_per_identity = 1;
        let d = Dt::with("durable-admission-deny", &mock.up, async_mode, dparams(), o).await;
        let first = d.t.spawn(d.t.post("/discord/hold/ok", r#"{"n":1}"#));
        let _ = d.held(1).await;
        let (p, b) =
            d.t.send(d.t.post("/discord/hold/ok", r#"{"n":2}"#))
                .await
                .unwrap();
        assert_eq!(
            (p.status.as_u16(), code(&b)),
            (503, "identity_cap".to_string()),
            "async={async_mode}"
        );
        d.has("deny", 1).await;
        let deny = d
            .records()
            .into_iter()
            .find(|v| v["kind"] == "deny")
            .unwrap();
        assert_eq!(deny["code"], "identity_cap");
        assert!(
            d.t.lines().iter().all(|v| v["decision"] != "deny"),
            "async={async_mode}: the refusal deny is on stdout: {}",
            d.t.text()
        );
        d.t.app.hold.drain_pending();
        let _ = first.await;
    }
}

// ---------------------------------------------------------------- records of the held route

#[tokio::test]
async fn held_route_records_go_to_the_file_only_and_carry_the_envelope() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let d = Dt::new("durable-routing", &mock.up, async_mode).await;
        let h = d.t.spawn(d.t.post("/discord/hold/ok", "{}"));
        let id = d.held(1).await;
        assert_eq!(d.t.app.hold.deny(&id, "alice"), DenyResult::Denied);
        let _ = h.await;
        d.has("denied", 1).await;
        let recs = d.records();
        let held = recs.iter().find(|v| v["kind"] == "held").unwrap();
        for key in [
            "v",
            "boot",
            "seq",
            "ts_ms",
            "mono_ms",
            "kind",
            "request_id",
            "pipeline",
        ] {
            assert!(held.get(key).is_some(), "{key} missing: {held}");
        }
        assert!(held.get("transition").is_none(), "kind replaces transition");
        assert_eq!(held["pipeline"], "passthrough");
        // Nothing of the held route went to stdout, the evidence line aside.
        assert!(d.t.transitions().is_empty(), "{}", d.t.text());
        assert!(d
            .t
            .lines()
            .iter()
            .all(|v| v["decision"].is_null() || v["decision"] != "deny"));
        d.t.assert_clean();
    }
}

#[tokio::test]
async fn held_route_denies_go_to_the_file_and_other_routes_stay_on_stdout() {
    let mock = Mock::start().await;
    let d = Dt::new("durable-deny-routing", &mock.up, false).await;
    // A refusal inside the hold path: wrong content type.
    let req =
        d.t.builder(&d.t.key, "POST", "/discord/hold/ok")
            .header("content-type", "text/plain")
            .body(Body::from("x"))
            .unwrap();
    let (p, _) = d.t.send(req).await.unwrap();
    assert_eq!(p.status, 400);
    d.has("deny", 1).await;
    // A refusal before the hold path (no grant) stays on stdout, as today.
    let req =
        d.t.builder(&d.t.key, "GET", "/discord/nowhere")
            .body(Body::empty())
            .unwrap();
    let (p, _) = d.t.send(req).await.unwrap();
    assert!(p.status.is_client_error());
    assert_eq!(
        d.count("deny"),
        1,
        "the no-grant refusal is not in the file"
    );
    assert!(
        d.t.lines()
            .iter()
            .any(|v| v["decision"] == "deny" && v["code"] == "no_grant"),
        "{}",
        d.t.text()
    );
}

#[tokio::test]
async fn a_refusal_whose_record_cannot_be_written_stands_unchanged() {
    let mock = Mock::start().await;
    let mut p = dparams();
    p.retry = Duration::from_secs(3600);
    let d = Dt::with("durable-deny-down", &mock.up, false, p, Opts::default()).await;
    d.fs.script_sync([SyncAct::Err(libc::EIO)]);
    // Fail the sink with a `held` write, then refuse a request while it is down.
    let (p, b) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert!(unavailable(&p, &b));
    let req =
        d.t.builder(&d.t.key, "POST", "/discord/hold/ok")
            .header("content-type", "text/plain")
            .body(Body::from("x"))
            .unwrap();
    let (p, _) = d.t.send(req).await.unwrap();
    assert_eq!(
        p.status, 400,
        "the refusal is not turned into audit_unavailable"
    );
    let c = d.sink.counters();
    assert!(c.write_failures_non_waiting >= 1, "{c:?}");
}

// ---------------------------------------------------------------- the forward claim (4.2)

/// A request held on `path`. Returns its id, and for the async path the poll token. The blocking
/// path's handler runs in the returned task.
struct Submitted {
    id: String,
    token: Option<String>,
    task: Option<tokio::task::JoinHandle<Result<(http::response::Parts, Bytes), ()>>>,
}

impl Dt {
    async fn submit(&self, async_mode: bool, path: &str, body: &str) -> Submitted {
        let n = self
            .records()
            .iter()
            .filter(|v| v["kind"] == "held")
            .count()
            + 1;
        if async_mode {
            let (p, b) = self.t.send(self.t.post(path, body)).await.unwrap();
            assert_eq!(p.status, 202, "{}", String::from_utf8_lossy(&b));
            let v: Value = serde_json::from_slice(&b).unwrap();
            let id = v["request_id"].as_str().unwrap().to_string();
            assert_eq!(self.held(n).await, id);
            Submitted {
                id,
                token: Some(v["poll_token"].as_str().unwrap().to_string()),
                task: None,
            }
        } else {
            let task = self.t.spawn(self.t.post(path, body));
            let id = self.held(n).await;
            until("entry pending", || {
                self.t.app.hold.state(&id) == Some(State::Pending)
            })
            .await;
            Submitted {
                id,
                token: None,
                task: Some(task),
            }
        }
    }
}

#[tokio::test]
async fn approved_and_forward_started_are_durable_and_the_flow_completes() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let d = Dt::new("durable-pair", &mock.up, async_mode).await;
        let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
        assert_eq!(
            d.t.app.hold.approve(&s.id, "alice").await,
            ApproveResult::Success
        );
        match (&s.task, &s.token) {
            (Some(_), _) => {}
            (None, Some(tok)) => {
                d.poll_until(tok, "approved_and_sent").await;
            }
            _ => unreachable!(),
        }
        if let Some(task) = s.task {
            let (p, b) = task.await.unwrap().unwrap();
            assert_eq!((p.status.as_u16(), &b[..]), (200, &b"ok"[..]));
        }
        d.has("completed", 1).await;
        assert_eq!(
            d.kinds(),
            ["start", "held", "approved", "forward_started", "completed"],
            "async={async_mode}"
        );
        let recs = d.records();
        let approved = recs.iter().find(|v| v["kind"] == "approved").unwrap();
        assert_eq!(approved["approver"], "alice");
        assert_eq!(approved["request_id"], s.id);
        // The approver is named once, in the file; stdout has no hold transition.
        assert!(d.t.transitions().is_empty(), "{}", d.t.text());
        assert_eq!(mock.recorded().len(), 1);
        d.t.assert_clean();
    }
}

#[tokio::test]
async fn a_pair_that_is_not_durable_refuses_the_forward_and_opens_no_connection() {
    use crate::durable::fault::WriteAct;
    // The failure is injected three ways: the sync, the write of `forward_started`, and a sink
    // that is already down when the approval arrives.
    for how in ["sync", "write", "down"] {
        for async_mode in [false, true] {
            let raw = Raw::start().await;
            let mut p = dparams();
            p.retry = Duration::from_secs(3600);
            let mut o = Opts::default();
            o.limits.cooldown = Duration::from_secs(30);
            let d = Dt::with("durable-pair-fails", &raw.up, async_mode, p, o).await;
            let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
            match how {
                "sync" => d.fs.script_sync([SyncAct::Err(libc::EIO)]),
                "write" => d.fs.script_write([WriteAct::Ok, WriteAct::Err(libc::EIO)]),
                _ => d.fs.fail_syncs_forever(libc::EIO),
            }
            if how == "down" {
                // Take the sink down with a non-waiting record before the approval.
                d.sink.append_non_waiting(side_record("completed"));
                until("sink failed", || {
                    d.sink.health() != crate::durable::Health::Healthy
                })
                .await;
            }
            let result = d.t.app.hold.approve(&s.id, "alice").await;
            assert_eq!(
                result,
                ApproveResult::AuditUnavailable,
                "{how} async={async_mode}"
            );
            if let (None, Some(tok)) = (&s.task, &s.token) {
                d.poll_until(tok, "send_failed").await;
            }
            if let Some(task) = s.task {
                let (p, b) = task.await.unwrap().unwrap();
                assert!(unavailable(&p, &b), "{how}: {p:?} {b:?}");
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(
                raw.accepted.load(Ordering::SeqCst),
                0,
                "{how}: a connection was opened"
            );
            assert_eq!(
                raw.bytes.load(Ordering::SeqCst),
                0,
                "{how}: request bytes reached upstream"
            );
            assert_eq!(d.t.app.hold.claiming_len(), 0);
        }
    }
}

/// Hold the claim at `gate` with `set`, approve, and return what the caller and the approver saw
/// after `during` ran while the handler was held.
async fn claim_race(
    tag: &str,
    async_mode: bool,
    at_claiming: bool,
    during: impl FnOnce(&Dt),
) -> (Dt, Raw, ApproveResult, Option<(u16, String)>, Option<Value>) {
    let raw = Raw::start().await;
    let d = Dt::new(tag, &raw.up, async_mode).await;
    let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
    let gate = Gate::new();
    if at_claiming {
        d.t.app.pause.set_claiming(Arc::clone(&gate));
    } else {
        d.t.app.pause.set_after_approve(Arc::clone(&gate));
    }
    let table = Arc::clone(&d.t.app.hold);
    let id = s.id.clone();
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    tokio::time::timeout(Duration::from_secs(5), gate.arrived())
        .await
        .expect("handler reached the gate");
    during(&d);
    gate.release();
    let result = approve.await.unwrap();
    let mut seen = None;
    let mut polled = None;
    if let Some(task) = s.task {
        let (p, b) = task.await.unwrap().unwrap();
        seen = Some((p.status.as_u16(), code(&b)));
    }
    if let Some(tok) = &s.token {
        polled = Some(d.poll_until(tok, "dropped").await);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    (d, raw, result, seen, polled)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_before_the_claim_sends_nothing_and_writes_no_forward_started() {
    for async_mode in [false, true] {
        let (d, raw, result, seen, polled) =
            claim_race("durable-shutdown-before", async_mode, false, |d| {
                assert_eq!(d.t.app.hold.drain_pending(), 0);
            })
            .await;
        assert_eq!(result, ApproveResult::ApprovedButAbandoned);
        if !async_mode {
            assert_eq!(seen, Some((503, "shutdown".to_string())));
        } else {
            assert_eq!(polled.unwrap()["status"], "dropped");
        }
        d.has("abandoned_after_approve", 1).await;
        assert_eq!(d.count("forward_started"), 0);
        assert_eq!(
            d.count("approved"),
            0,
            "approved is written with forward_started only"
        );
        assert_eq!(raw.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(raw.bytes.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_during_the_claim_does_not_send_and_is_closed_out_with_claim_aborted() {
    for async_mode in [false, true] {
        let (d, raw, result, seen, polled) =
            claim_race("durable-shutdown-during", async_mode, true, |d| {
                // The claim is open: shutdown waits for it for at most the grace, and the claim
                // is not sent when it ends.
                assert_eq!(d.t.app.hold.claiming_len(), 1);
                assert_eq!(d.t.app.hold.drain_pending(), 0);
            })
            .await;
        assert_eq!(result, ApproveResult::ApprovedButAbandoned);
        if !async_mode {
            assert_eq!(seen, Some((503, "shutdown".to_string())));
        } else {
            assert_eq!(polled.unwrap()["status"], "dropped");
        }
        d.has("claim_aborted", 1).await;
        // `forward_started` is durable for a request that sent nothing, and `claim_aborted`
        // closes it: the conservative direction for a reader (design 4.2, 7.3).
        let k = d.kinds();
        let fs_at = k.iter().position(|x| x == "forward_started").unwrap();
        let ab_at = k.iter().position(|x| x == "claim_aborted").unwrap();
        assert!(fs_at < ab_at, "{k:?}");
        assert_eq!(raw.accepted.load(Ordering::SeqCst), 0, "no connection");
        assert_eq!(raw.bytes.load(Ordering::SeqCst), 0);
        assert_eq!(d.t.app.hold.claiming_len(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_change_during_the_claim_is_not_sent() {
    for async_mode in [false, true] {
        let (d, raw, result, seen, polled) =
            claim_race("durable-policy-during", async_mode, true, |d| {
                d.t.rewrite(|s| without_grant(&s, PILOT_HOLD));
            })
            .await;
        assert_eq!(result, ApproveResult::PolicyChanged);
        if !async_mode {
            assert_eq!(seen, Some((503, "dropped_on_reload".to_string())));
        } else {
            assert_eq!(polled.unwrap()["status"], "dropped");
        }
        d.has("claim_aborted", 1).await;
        let aborted = d
            .records()
            .into_iter()
            .find(|v| v["kind"] == "claim_aborted")
            .unwrap();
        assert_eq!(aborted["code"], "dropped_on_reload");
        assert_eq!(raw.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(raw.bytes.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_waits_for_an_open_claim_for_at_most_the_grace() {
    let raw = Raw::start().await;
    let d = Dt::new("durable-wait-claims", &raw.up, false).await;
    let s = d.submit(false, "/discord/hold/ok", "{}").await;
    let gate = Gate::new();
    d.t.app.pause.set_claiming(Arc::clone(&gate));
    let table = Arc::clone(&d.t.app.hold);
    let id = s.id.clone();
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    gate.arrived().await;
    d.t.app.hold.drain_pending();
    assert!(!d.t.app.hold.wait_claims(Duration::from_millis(200)).await);
    let table = Arc::clone(&d.t.app.hold);
    let waiter = tokio::spawn(async move { table.wait_claims(Duration::from_secs(5)).await });
    gate.release();
    assert!(waiter.await.unwrap());
    approve.await.unwrap();
    s.task.unwrap().await.unwrap().ok();
    assert_eq!(raw.bytes.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approval_plane_stays_bounded_while_the_pair_waits_on_a_blocked_sink() {
    for async_mode in [false, true] {
        let raw = Raw::start().await;
        // A write bound above the 2 s confirmation, so the approver gives up first.
        let mut p = dparams();
        p.write_timeout = Duration::from_secs(6);
        let d = Dt::with(
            "durable-approve-bounded",
            &raw.up,
            async_mode,
            p,
            Opts::default(),
        )
        .await;
        let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
        d.fs.script_sync([SyncAct::Block]);
        let t0 = Instant::now();
        let table = Arc::clone(&d.t.app.hold);
        let id = s.id.clone();
        let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
        until("pair sync blocked", || d.fs.blocked() == 1).await;
        // While the pair waits, the table answers at once.
        let table = Arc::clone(&d.t.app.hold);
        let probe = tokio::task::spawn_blocking(move || {
            let t = Instant::now();
            let _ = (table.list(), table.pending_len(), table.claiming_len());
            let _ = table.deny("nope", "a");
            t.elapsed()
        });
        let took = tokio::time::timeout(Duration::from_secs(1), probe)
            .await
            .expect("the table answered during the claim")
            .unwrap();
        assert!(took < Duration::from_millis(200), "{took:?}");
        // The approver is released by the confirmation bound, never by the audit ack.
        let result = tokio::time::timeout(Duration::from_secs(4), approve)
            .await
            .expect("approve returned within the confirmation bound")
            .unwrap();
        assert_eq!(result, ApproveResult::ApprovedUnconfirmed);
        assert!(t0.elapsed() < Duration::from_secs(4));
        assert_eq!(
            raw.accepted.load(Ordering::SeqCst),
            0,
            "nothing connected while blocked"
        );
        d.fs.release(Release::Ok);
        // Unblocked, the pair is durable and the request goes out.
        until("request bytes", || raw.bytes.load(Ordering::SeqCst) > 0).await;
        let _ = s;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_connect_leaves_forward_started_then_connect_failed() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let o = Opts {
            port: Some(dead),
            ..Opts::default()
        };
        let d = Dt::with("durable-refused", &mock.up, async_mode, dparams(), o).await;
        let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
        // Approver: the connection never exists, so the confirmation says so.
        assert_eq!(
            d.t.app.hold.approve(&s.id, "alice").await,
            ApproveResult::ConnectFailed
        );
        if let Some(task) = s.task {
            let (p, b) = task.await.unwrap().unwrap();
            assert_eq!(
                (p.status.as_u16(), code(&b)),
                (503, "connect_failed".to_string())
            );
        }
        if let Some(tok) = &s.token {
            d.poll_until(tok, "send_failed").await;
        }
        d.has("connect_failed", 1).await;
        let k = d.kinds();
        let fs_at = k.iter().position(|x| x == "forward_started").unwrap();
        let cf_at = k.iter().position(|x| x == "connect_failed").unwrap();
        assert!(fs_at < cf_at, "forward_started, then connect_failed: {k:?}");
        assert_eq!(mock.hits(), 0);
    }
}

// ---------------------------------------------------------------- refusal wire (test 5)

/// Every failure of the writer at the seam, as one name. Each makes the next gating write of the
/// stage fail or be refused.
const FAILURES: [&str; 8] = [
    "write_error",
    "short_then_error",
    "enospc",
    "sync_error",
    "ack_timeout",
    "stuck",
    "queue_full",
    "quota",
];

/// The sizes of the `start` line and of the file after one `held` record, measured on a dry run
/// so the quota case can set a cap that fits exactly the records before the one to refuse.
async fn measured_sizes() -> (u64, u64) {
    let mock = Mock::start().await;
    let d = Dt::new("durable-measure", &mock.up, false).await;
    let start = d.fs.files().values().map(|f| f.len() as u64).sum();
    let s = d.submit(false, "/discord/hold/ok", "{}").await;
    let after_held = d.fs.files().values().map(|f| f.len() as u64).sum();
    d.t.app.hold.drain_pending();
    let _ = s.task.unwrap().await;
    (start, after_held)
}

async fn failure_case(kind: &str, pair_stage: bool, async_mode: bool) {
    use crate::durable::fault::WriteAct;
    let (start_len, held_len) = measured_sizes().await;
    let raw = Raw::start().await;
    let mut p = dparams();
    p.retry = Duration::from_secs(3600);
    p.write_timeout = Duration::from_millis(300);
    match kind {
        "queue_full" => {
            p.channel_capacity = 2;
            p.write_timeout = Duration::from_secs(10);
        }
        "quota" => {
            // The cap fits the records before the one that is refused, and not that one.
            p.max_total_bytes = if pair_stage {
                held_len + 20
            } else {
                start_len + 20
            };
        }
        _ => {}
    }
    let tag = format!("durable-refuse-{kind}");
    let d = Dt::with(&tag, &raw.up, async_mode, p, Opts::default()).await;
    // The held record is written first when the failure is for the pair.
    let s = if pair_stage {
        Some(d.submit(async_mode, "/discord/hold/ok", "{}").await)
    } else {
        None
    };
    let skip = usize::from(pair_stage);
    let ok = || vec![WriteAct::Ok; skip];
    let ok_sync = || vec![SyncAct::Ok; skip];
    match kind {
        "write_error" => {
            d.fs.script_write(ok().into_iter().chain([WriteAct::Err(libc::EIO)]))
        }
        "short_then_error" => d.fs.script_write(
            ok().into_iter()
                .chain([WriteAct::ShortThenErr(10, libc::EIO)]),
        ),
        "enospc" => {
            d.fs.script_write(ok().into_iter().chain([WriteAct::Err(libc::ENOSPC)]))
        }
        "sync_error" => {
            d.fs.script_sync(ok_sync().into_iter().chain([SyncAct::Err(libc::EIO)]))
        }
        "ack_timeout" => {
            d.fs.script_sync(ok_sync().into_iter().chain([SyncAct::Block]))
        }
        "stuck" => {
            d.fs.script_sync([SyncAct::Block]);
            d.sink.append_non_waiting(side_record("completed"));
            until("writer blocked", || d.fs.blocked() == 1).await;
            until("stuck", || d.sink.health() == crate::durable::Health::Stuck).await;
        }
        "queue_full" => {
            d.fs.script_sync([SyncAct::Block]);
            // One job is in the writer (taken before the next is queued), two fill the queue.
            let sink = Arc::clone(&d.sink);
            tokio::spawn(async move { sink.append_gating(side_record("held")).await });
            until("writer blocked", || d.fs.blocked() == 1).await;
            for _ in 0..2 {
                let sink = Arc::clone(&d.sink);
                tokio::spawn(async move { sink.append_gating(side_record("held")).await });
            }
            until("queue full", || d.sink.counters().queue_depth == 2).await;
        }
        "quota" => {}
        other => panic!("{other}"),
    }
    let t0 = Instant::now();
    let case = format!("{kind} pair={pair_stage} async={async_mode}");
    if let Some(s) = s {
        let result = d.t.app.hold.approve(&s.id, "alice").await;
        assert!(
            matches!(
                result,
                ApproveResult::AuditUnavailable | ApproveResult::ApprovedUnconfirmed
            ),
            "{case}: {result:?}"
        );
        if let Some(task) = s.task {
            let (p, b) = task.await.unwrap().unwrap();
            assert!(unavailable(&p, &b), "{case}: {p:?} {b:?}");
        }
        if let Some(tok) = &s.token {
            d.poll_until(tok, "send_failed").await;
        }
    } else {
        let (p, b) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
        assert!(unavailable(&p, &b), "{case}: {p:?} {b:?}");
        assert_eq!(d.t.app.hold.pending_len(), 0, "{case}");
        assert_eq!(
            d.t.app.polls.pending_len(),
            0,
            "{case}: a poll token exists"
        );
    }
    // The fast-fail kinds answer at once.
    if matches!(kind, "stuck" | "queue_full" | "quota") {
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "{case}: {:?}",
            t0.elapsed()
        );
    }
    if kind == "ack_timeout" || kind == "stuck" || kind == "queue_full" {
        // A late success of the blocked write must not send a refused request.
        d.fs.release(Release::Ok);
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        raw.accepted.load(Ordering::SeqCst),
        0,
        "{case}: a connection was opened"
    );
    assert_eq!(
        raw.bytes.load(Ordering::SeqCst),
        0,
        "{case}: a request byte was sent"
    );
    assert_eq!(d.t.app.hold.claiming_len(), 0, "{case}");
    assert_eq!(d.t.app.hold.reserved_len(), 0, "{case}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_writer_failure_gives_the_exact_503_and_sends_nothing_on_both_paths() {
    for kind in FAILURES {
        for pair_stage in [false, true] {
            for async_mode in [false, true] {
                failure_case(kind, pair_stage, async_mode).await;
            }
        }
    }
}

#[tokio::test]
async fn the_refusal_is_not_distinguishable_by_cause() {
    // Same status, header and body for a write error and for a quota refusal.
    let (start_len, _) = measured_sizes().await;
    let mut seen = Vec::new();
    for quota in [false, true] {
        let mock = Mock::start().await;
        let mut p = dparams();
        p.retry = Duration::from_secs(3600);
        if quota {
            p.max_total_bytes = start_len + 20;
        }
        let d = Dt::with("durable-cause", &mock.up, false, p, Opts::default()).await;
        if !quota {
            d.fs.script_write([crate::durable::fault::WriteAct::Err(libc::EIO)]);
        }
        let (p, b) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
        let mut headers: Vec<_> = p
            .headers
            .iter()
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        headers.sort();
        seen.push((p.status.as_u16(), headers, b.to_vec()));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(
        String::from_utf8_lossy(&seen[0].2),
        r#"{"ap_decision":"unavailable","code":"audit_unavailable"}"#
    );
}

// ---------------------------------------------------------------- order (test 6)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_order_of_durability_connect_and_first_byte_is_held_by_stamps() {
    for async_mode in [false, true] {
        let clock = Arc::new(AtomicU64::new(0));
        let raw = Raw::start_stamped(Some(Arc::clone(&clock))).await;
        let fs = MemFs::with_clock(Arc::clone(&clock));
        let sink = start_sink(&fs, dparams());
        let o = Opts {
            durable: Some(Arc::clone(&sink)),
            route_extra: if async_mode {
                ASYNC_MODE.to_string()
            } else {
                String::new()
            },
            ..Opts::default()
        };
        let d = Dt {
            t: Ht::with("durable-order", &raw.up, o).await,
            fs,
            sink,
        };
        let s = d
            .submit(async_mode, "/discord/hold/ok", r#"{"order":1}"#)
            .await;
        assert_eq!(
            raw.accept_stamp.load(Ordering::SeqCst),
            0,
            "no connect before approval"
        );
        assert_eq!(
            d.t.app.hold.approve(&s.id, "alice").await,
            ApproveResult::Success
        );
        until("first byte", || raw.byte_stamp.load(Ordering::SeqCst) > 0).await;
        // The `sync_data` calls, in order: start, held, then the pair (one sync for both).
        let syncs: Vec<u64> =
            d.fs.log()
                .into_iter()
                .filter(|(_, c)| matches!(c, crate::durable::fault::Call::SyncData))
                .map(|(stamp, _)| stamp)
                .collect();
        // A later `completed` may add a fourth; the first three are the ones that gate.
        assert!(
            syncs.len() >= 3,
            "start, held, approved+forward_started: {syncs:?}"
        );
        let (held_sync, pair_sync) = (syncs[1], syncs[2]);
        let (accept, byte) = (
            raw.accept_stamp.load(Ordering::SeqCst),
            raw.byte_stamp.load(Ordering::SeqCst),
        );
        assert!(held_sync < pair_sync, "held is durable before the pair");
        assert!(
            pair_sync < accept,
            "forward_started durable before the TCP accept: {syncs:?} {accept}"
        );
        assert!(accept < byte, "accept before the first request byte");
        // The raw upstream never answers: end the handler instead of waiting for a response.
        if let Some(task) = s.task {
            task.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_connects_while_the_pair_sync_is_blocked_and_the_connect_follows_its_release() {
    for async_mode in [false, true] {
        let raw = Raw::start().await;
        let mut p = dparams();
        p.write_timeout = Duration::from_secs(6);
        let d = Dt::with(
            "durable-order-blocked",
            &raw.up,
            async_mode,
            p,
            Opts::default(),
        )
        .await;
        let s = d.submit(async_mode, "/discord/hold/ok", "{}").await;
        d.fs.script_sync([SyncAct::Block]);
        let table = Arc::clone(&d.t.app.hold);
        let id = s.id.clone();
        let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
        until("pair sync blocked", || d.fs.blocked() == 1).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            raw.accepted.load(Ordering::SeqCst),
            0,
            "connected before forward_started was durable"
        );
        assert_eq!(raw.bytes.load(Ordering::SeqCst), 0);
        d.fs.release(Release::Ok);
        until("connect after the release", || {
            raw.accepted.load(Ordering::SeqCst) == 1
        })
        .await;
        let _ = approve.await;
        let _ = s;
    }
}

// ---------------------------------------------------------------- hostile load (test 7)

fn file_bytes(fs: &MemFs) -> usize {
    fs.files().values().map(|d| d.len()).sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_on_a_stalled_sink_is_refused_promptly_and_the_approval_plane_stays_up() {
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let mut p = dparams();
        p.write_timeout = Duration::from_millis(150);
        p.channel_capacity = 32;
        let mut o = Opts::default();
        o.limits.max_total = 4096;
        o.limits.max_per_identity = 4096;
        let d = Dt::with("durable-flood-stuck", &mock.up, async_mode, p, o).await;
        // One entry is already held and pending: the approval plane has something to answer.
        let h1 = d.t.spawn(d.t.post("/discord/hold/ok", r#"{"n":1}"#));
        let id1 = d.held(1).await;
        until("first pending", || {
            d.t.app.hold.state(&id1) == Some(State::Pending)
        })
        .await;
        // The sink stalls. The next request pays one `write_timeout_ms`; the sink is then `Stuck`.
        d.fs.script_sync([SyncAct::Block]);
        let (p1, b1) = d.t.send(d.t.post("/discord/hold/ok", "{}")).await.unwrap();
        assert!(unavailable(&p1, &b1), "async={async_mode}: {p1:?}");
        assert_eq!(d.sink.health(), crate::durable::Health::Stuck);
        // A flood now fails fast: no `write_timeout_ms` per request.
        let t0 = Instant::now();
        let mut handles = Vec::new();
        for i in 0..300 {
            handles.push(d.t.spawn(d.t.post("/discord/hold/ok", &format!("{{\"n\":{i}}}"))));
        }
        for h in handles {
            let (p, b) = h.await.unwrap().unwrap();
            assert!(unavailable(&p, &b), "async={async_mode}: {p:?}");
        }
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "300 refusals took {:?}",
            t0.elapsed()
        );
        // The approval plane answers within 200 ms during the stall.
        let table = Arc::clone(&d.t.app.hold);
        let probe = tokio::task::spawn_blocking(move || {
            let t0 = Instant::now();
            assert_eq!(table.list().len(), 1);
            assert_eq!(table.reserved_len(), 0);
            t0.elapsed()
        });
        let took = probe.await.unwrap();
        assert!(took < Duration::from_millis(200), "{took:?}");
        assert_eq!(d.t.app.hold.deny(&id1, "alice"), DenyResult::Denied);
        let _ = h1.await;
        // Nothing reached the upstream and nothing was left reserved.
        assert_eq!(d.t.app.hold.reserved_len(), 0);
        d.fs.release(Release::Ok);
        d.t.app.hold.drain_pending();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_read_outcomes_on_stdout_does_not_change_the_files_byte_count() {
    let mock = Mock::start().await;
    let d = Dt::new("durable-read-flood", &mock.up, false).await;
    let before = file_bytes(&d.fs);
    let lines_before = d.t.text().len();
    for _ in 0..300 {
        let req =
            d.t.builder(&d.t.key, "GET", "/discord/me")
                .body(Body::empty())
                .unwrap();
        let (p, _) = d.t.send(req).await.unwrap();
        assert_eq!(p.status, 200);
    }
    assert!(
        d.t.text().len() > lines_before,
        "the reads were audited on stdout"
    );
    assert_eq!(file_bytes(&d.fs), before, "the file did not grow");
}

// ---------------------------------------------------------------- canary (test 9, design 6.2)

const C_QUERY: &str = "CANARYQUERY-7f3a";
const C_BODY: &str = "CANARYBODY-7f3a";
const C_TARGET: &str = "CANARYTARGET-7f3a";
const C_PATH_TAIL: &str = "CANARYPATHTAIL-7f3a";

fn canary_request(d: &Dt) -> Request<Body> {
    let body = format!(r#"{{"c":"{C_BODY}"}}"#);
    // The oversized path carries its canary past the 256-byte cut, the oversized target past 128.
    let path = format!("/discord/hold/{}{C_PATH_TAIL}?q={C_QUERY}", "a".repeat(400));
    d.t.builder(&d.t.key, "POST", &path)
        .header("content-type", "application/json")
        .header("content-length", body.len())
        .header("x-amz-target", format!("{C_TARGET}{}", "t".repeat(400)))
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_canary_is_in_no_sink_file_no_stderr_line_and_no_health_text() {
    use crate::durable::fault::WriteAct;
    for async_mode in [false, true] {
        let mock = Mock::start().await;
        let fs = MemFs::new();
        let stderr: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let notice: crate::durable::Notice = {
            let s = Arc::clone(&stderr);
            Arc::new(move |m| s.lock().unwrap().push(m.to_string()))
        };
        let mut p = dparams();
        p.write_timeout = Duration::from_millis(200);
        p.retry = Duration::from_millis(20);
        let sink = DurableSink::start(Box::new(fs.clone()), p, notice).expect("sink starts");
        let o = Opts {
            durable: Some(Arc::clone(&sink)),
            route_extra: if async_mode {
                ASYNC_MODE.to_string()
            } else {
                String::new()
            },
            ..Opts::default()
        };
        let d = Dt {
            t: Ht::with("durable-canary", &mock.up, o).await,
            fs: fs.clone(),
            sink: Arc::clone(&sink),
        };
        let healthy = || {
            until("healthy", || {
                d.sink.health() == crate::durable::Health::Healthy
            })
        };
        // A healthy hold and approval first, so the success path is searched too.
        let h = d.t.spawn(canary_request(&d));
        let id = d.held(1).await;
        until("pending", || {
            d.t.app.hold.state(&id) == Some(State::Pending)
        })
        .await;
        assert_eq!(
            d.t.app.hold.approve(&id, "alice").await,
            crate::hold::ApproveResult::Success
        );
        let _ = h.await;
        // Every failure of 4.3 on the `held` write: sync error, write error, ENOSPC, short write
        // then error, an ack timeout.
        for act in 0..5 {
            d.fs.clear_faults();
            healthy().await;
            match act {
                0 => d.fs.script_sync([SyncAct::Err(libc::EIO)]),
                1 => d.fs.script_write([WriteAct::Err(libc::EIO)]),
                2 => d.fs.script_write([WriteAct::Err(libc::ENOSPC)]),
                3 => d.fs.script_write([WriteAct::ShortThenErr(20, libc::EIO)]),
                _ => d.fs.script_sync([SyncAct::Block]),
            }
            let (pp, b) = d.t.send(canary_request(&d)).await.unwrap();
            assert!(unavailable(&pp, &b), "act {act}: {pp:?}");
            if act == 4 {
                // The sink is `Stuck`: a refusal without waiting, then release.
                let (pp, b) = d.t.send(canary_request(&d)).await.unwrap();
                assert!(unavailable(&pp, &b));
                d.fs.release(Release::Ok);
            }
        }
        healthy().await;
        // The quota latch: a second sink over the same kind of file with a tiny cap.
        let fs2 = MemFs::new();
        let mut p2 = dparams();
        p2.max_total_bytes = 700;
        let sink2 = DurableSink::start(
            Box::new(fs2.clone()),
            p2,
            Arc::new({
                let s = Arc::clone(&stderr);
                move |m| s.lock().unwrap().push(m.to_string())
            }),
        )
        .expect("quota sink starts");
        let o2 = Opts {
            durable: Some(Arc::clone(&sink2)),
            route_extra: if async_mode {
                ASYNC_MODE.to_string()
            } else {
                String::new()
            },
            ..Opts::default()
        };
        let d2 = Dt {
            t: Ht::with("durable-canary-quota", &mock.up, o2).await,
            fs: fs2.clone(),
            sink: sink2,
        };
        for _ in 0..3 {
            let _ = d2.t.send(canary_request(&d2)).await;
        }
        assert_eq!(d2.sink.health(), crate::durable::Health::Quota);
        // Search the serialized output of both sinks, stderr, the health text and stdout.
        let mut hay = String::new();
        for f in [&d.fs, &d2.fs] {
            for data in f.files().values() {
                hay.push_str(&String::from_utf8_lossy(data));
            }
        }
        hay.push_str(&stderr.lock().unwrap().join("\n"));
        hay.push_str(&format!(
            "{:?} {:?} {:?} {:?}",
            d.sink.health(),
            d.sink.counters(),
            d.sink.last_error(),
            d2.sink.health()
        ));
        // The sink files, stderr and the health text must not hold the path tail. Stdout is the
        // legacy best-effort stream (its path is not cut, as today), so it is searched for the
        // credential-class values only.
        let files_only = hay.clone();
        assert!(
            !files_only.contains(C_PATH_TAIL),
            "async={async_mode}: path tail in a file"
        );
        hay.push_str(&d.t.text());
        hay.push_str(&d2.t.text());
        let needles = [
            C_QUERY,
            C_BODY,
            C_TARGET,
            SENTINEL,
            d.t.key.as_str(),
            d.t.other_key.as_str(),
            d2.t.key.as_str(),
        ];
        for n in needles {
            assert!(!hay.contains(n), "async={async_mode}: {n} leaked");
        }
        // The searched output is not empty: the path is there, cut to its bound with a marker.
        assert!(hay.contains("\"kind\":\"held\""), "{hay}");
        assert!(
            hay.contains("..."),
            "an oversized path is cut with a marker"
        );
        d.t.app.hold.drain_pending();
    }
}
