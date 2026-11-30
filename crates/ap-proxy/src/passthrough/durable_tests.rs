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

const ASYNC_MODE: &str = "hold_mode = \"async\"";

fn unavailable(p: &http::response::Parts, b: &Bytes) -> bool {
    p.status == 503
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
