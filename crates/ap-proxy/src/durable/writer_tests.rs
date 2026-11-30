//! The writer at the seam (design section 10, stage 1 test 2): every failure of 4.3 is injected
//! through the in-memory backend, and the assertions read the backend's call log and files.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ap_core::audit::HoldRec;

use super::fault::{Call, MemFs, Release, SyncAct, WriteAct};
use super::record::Record;
use super::*;

pub(super) fn params() -> Params {
    Params {
        channel_capacity: 16,
        write_timeout: Duration::from_millis(200),
        retry: Duration::from_millis(20),
        max_record_bytes: 4096,
        max_total_bytes: 1 << 30,
        shutdown_grace: Duration::from_millis(300),
    }
}

pub(super) fn quiet() -> Notice {
    Arc::new(|_| {})
}

pub(super) fn hold_rec(transition: &'static str) -> Record {
    Record::from_hold(&HoldRec {
        request_id: "0123abcd0123abcd0123abcd0123abcd".into(),
        identity: "muse-pilot".into(),
        route: Some("discord".into()),
        method: "POST".into(),
        path: "/hold/ok".into(),
        digest: Some("ab".repeat(32)),
        transition,
        approver: None,
        code: None,
        status: None,
        duration_ms: 1,
        auth_present: true,
        upstream: None,
        policy_generation: None,
    })
    .unwrap()
}

pub(super) fn start(fs: &MemFs, p: Params) -> Arc<DurableSink> {
    DurableSink::start(Box::new(fs.clone()), p, quiet()).expect("sink starts")
}

pub(super) async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

pub(super) fn kinds(fs: &MemFs) -> Vec<String> {
    fs.records()
        .iter()
        .map(|v| v["kind"].as_str().unwrap_or("?").to_string())
        .collect()
}

fn seqs(fs: &MemFs) -> Vec<u64> {
    fs.records()
        .iter()
        .filter_map(|v| v["seq"].as_u64())
        .collect()
}

#[tokio::test]
async fn start_writes_a_durable_start_record_before_anything_else() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    let img = fs.crash_image();
    assert_eq!(img.len(), 1, "one segment, name durable");
    let text = String::from_utf8(img.values().next().unwrap().clone()).unwrap();
    let v: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(v["kind"], "start");
    assert_eq!(v["seq"], 1);
    assert_eq!(v["prev_tail"], "none");
    assert_eq!(v["boot"], sink.boot());
    assert_eq!(sink.health(), Health::Healthy);
    // Directory synced before the first record was written.
    let calls = fs.calls();
    let dir = calls.iter().position(|c| *c == Call::SyncDir).unwrap();
    let first_write = calls
        .iter()
        .position(|c| matches!(c, Call::Write(..)))
        .unwrap();
    assert!(dir < first_write);
}

#[tokio::test]
async fn an_ack_arrives_only_after_the_line_is_synced() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    let seq = sink.append_gating(hold_rec("held")).await.unwrap();
    assert_eq!(seq, 2);
    assert_eq!(sink.last_durable_seq(), 2);
    // What a crash would leave includes the acknowledged record.
    let img = fs.crash_image();
    let text = String::from_utf8(img.values().next().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.lines().nth(1).unwrap().contains("\"kind\":\"held\""));
    // One sync per record: start and held.
    assert_eq!(fs.count("sync_data"), 2);
    let calls = fs.calls();
    let last_write = calls
        .iter()
        .rposition(|c| matches!(c, Call::Write(..)))
        .unwrap();
    let last_sync = calls.iter().rposition(|c| *c == Call::SyncData).unwrap();
    assert!(last_write < last_sync);
}

#[tokio::test]
async fn short_writes_are_continued_until_the_line_is_whole() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_write([WriteAct::Short(3), WriteAct::Short(1), WriteAct::Ok]);
    sink.append_gating(hold_rec("held")).await.unwrap();
    let recs = fs.records();
    assert_eq!(recs.len(), 2, "no torn line: {:?}", fs.lines());
    assert_eq!(recs[1]["kind"], "held");
    assert_eq!(sink.health(), Health::Healthy);
}

#[tokio::test]
async fn a_write_error_refuses_and_goes_failed() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_write([WriteAct::Err(libc::EIO)]);
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Failed)
    );
    assert_eq!(sink.health(), Health::Failed);
    assert_eq!(sink.last_error(), ErrorClass::Write);
    // At once, without touching the backend.
    let calls = fs.calls().len();
    let t0 = Instant::now();
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Refused(Health::Failed))
    );
    assert!(t0.elapsed() < Duration::from_millis(50));
    assert_eq!(fs.calls().len(), calls);
    let c = sink.counters();
    assert_eq!(c.write_failures_gating, 1);
    assert!(c.refused >= 1);
}

#[tokio::test]
async fn enospc_on_write_is_its_own_class() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_write([WriteAct::Err(libc::ENOSPC)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    assert_eq!(sink.last_error(), ErrorClass::Enospc);
}

#[tokio::test]
async fn a_short_write_then_an_error_leaves_the_torn_line_in_place() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_write([WriteAct::ShortThenErr(10, libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    let files = fs.files();
    let data = String::from_utf8_lossy(files.values().next().unwrap());
    let last = data.split('\n').next_back().unwrap();
    assert_eq!(
        last.len(),
        10,
        "the torn line stays, nothing truncated: {data:?}"
    );
    assert!(!data.ends_with('\n'));
}

#[tokio::test]
async fn a_sync_error_is_not_an_ack_and_is_not_retried() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Failed)
    );
    assert_eq!(sink.last_error(), ErrorClass::Fsync);
    assert_eq!(sink.health(), Health::Failed);
    // The line was written but is not durable, and sync_data was not called a second time.
    assert_eq!(fs.count("sync_data"), 2, "start + the failed one only");
    let img = fs.crash_image();
    let text = String::from_utf8(img.values().next().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "only start is durable");
    assert_eq!(sink.last_durable_seq(), 1);
}

#[tokio::test]
async fn queued_jobs_fail_when_the_sink_fails() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    p.write_timeout = Duration::from_secs(5);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let a = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("writer blocked", || fs.blocked() == 1).await;
    let b = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("second job queued", || sink.counters().queue_depth == 1).await;
    fs.release(Release::Err(libc::EIO));
    assert_eq!(a.await.unwrap(), Err(AppendError::Failed));
    assert_eq!(b.await.unwrap(), Err(AppendError::Failed));
    assert_eq!(sink.counters().write_failures_gating, 2);
}

#[tokio::test]
async fn an_ack_timeout_then_fast_fail_then_a_late_success_without_a_gap() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Block]);
    let t0 = Instant::now();
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Timeout)
    );
    assert!(t0.elapsed() >= Duration::from_millis(190));
    assert_eq!(sink.counters().timeouts, 1);
    assert_eq!(sink.last_error(), ErrorClass::Timeout);
    assert_eq!(sink.health(), Health::Stuck);
    // Stuck: later requests fail at once, with no wait.
    let t1 = Instant::now();
    for _ in 0..20 {
        assert_eq!(
            sink.append_gating(hold_rec("held")).await,
            Err(AppendError::Refused(Health::Stuck))
        );
    }
    assert!(
        t1.elapsed() < Duration::from_millis(100),
        "no per-request wait"
    );
    // The call returns Ok late: the descriptor is trusted, no gap, one late ack.
    fs.release(Release::Ok);
    until("healthy again", || sink.health() == Health::Healthy).await;
    until("late ack counted", || sink.counters().late_acks == 1).await;
    assert_eq!(sink.counters().gaps, 0);
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(3));
    assert!(!kinds(&fs).contains(&"gap".to_string()));
    // The timed-out record exists: uncertainty, not loss.
    assert_eq!(kinds(&fs), ["start", "held", "held"]);
}

#[tokio::test]
async fn a_cancelled_job_the_writer_has_not_taken_consumes_no_seq() {
    let fs = MemFs::new();
    let mut p = params();
    p.write_timeout = Duration::from_millis(300);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let first = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("writer blocked", || fs.blocked() == 1).await;
    // Queued behind the blocked job; its requester gives up first.
    let second = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("approved")).await })
    };
    assert_eq!(second.await.unwrap(), Err(AppendError::Timeout));
    fs.release(Release::Ok);
    assert_eq!(first.await.unwrap(), Err(AppendError::Timeout));
    until("skipped", || sink.counters().cancelled_skipped == 1).await;
    until("healthy", || sink.health() == Health::Healthy).await;
    assert_eq!(sink.append_gating(hold_rec("completed")).await, Ok(3));
    assert_eq!(seqs(&fs), [1, 2, 3], "no hole");
    assert_eq!(kinds(&fs), ["start", "held", "completed"]);
}

#[tokio::test]
async fn a_dropped_request_cancels_its_queued_job() {
    let fs = MemFs::new();
    let mut p = params();
    p.write_timeout = Duration::from_secs(5);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let first = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("writer blocked", || fs.blocked() == 1).await;
    let second = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("approved")).await })
    };
    until("queued", || sink.counters().queue_depth == 1).await;
    second.abort();
    let _ = second.await;
    fs.release(Release::Ok);
    assert_eq!(first.await.unwrap(), Ok(2));
    until("skipped", || sink.counters().cancelled_skipped == 1).await;
    assert_eq!(kinds(&fs), ["start", "held"]);
}

#[tokio::test]
async fn the_probe_is_writer_free_and_never_touches_the_disk() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Block]);
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Timeout)
    );
    let before = fs.calls().len();
    for _ in 0..50 {
        let _ = sink.append_gating(hold_rec("held")).await;
        let _ = sink.health();
        let _ = sink.counters();
    }
    assert_eq!(
        fs.calls().len(),
        before,
        "no backend call while the writer is blocked"
    );
    fs.release(Release::Ok);
}

#[tokio::test]
async fn shutdown_exits_by_the_grace_with_the_writer_blocked() {
    let fs = MemFs::new();
    let mut p = params();
    p.shutdown_grace = Duration::from_millis(150);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let _ = sink.append_gating(hold_rec("held")).await;
    let t0 = Instant::now();
    assert!(!sink.shutdown().await, "not drained: the writer is blocked");
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_millis(140) && took < Duration::from_secs(2),
        "{took:?}"
    );
    // New appends are refused during and after shutdown.
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::ShuttingDown)
    );
    fs.release(Release::Ok);
}

#[tokio::test]
async fn shutdown_drains_what_is_queued() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    for _ in 0..5 {
        sink.append_non_waiting(hold_rec("completed"));
    }
    assert!(sink.shutdown().await);
    assert_eq!(kinds(&fs).len(), 6);
    assert_eq!(sink.counters().queue_depth, 0);
}

#[tokio::test]
async fn a_full_queue_refuses_at_once_and_a_pair_needs_two_slots() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 4;
    p.write_timeout = Duration::from_secs(5);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let mut waiting = Vec::new();
    {
        let s = Arc::clone(&sink);
        waiting.push(tokio::spawn(async move {
            s.append_gating(hold_rec("held")).await
        }));
    }
    until("writer blocked", || fs.blocked() == 1).await;
    // Three more fit (capacity 4 counts queued jobs; the blocked one was taken).
    for _ in 0..3 {
        let s = Arc::clone(&sink);
        waiting.push(tokio::spawn(async move {
            s.append_gating(hold_rec("held")).await
        }));
    }
    until("queue holds three", || sink.counters().queue_depth == 3).await;
    // One slot left: a pair is refused, a single record is queued.
    assert_eq!(
        sink.append_gating_pair(hold_rec("approved"), hold_rec("forward_started"))
            .await,
        Err(AppendError::QueueFull)
    );
    {
        let s = Arc::clone(&sink);
        waiting.push(tokio::spawn(async move {
            s.append_gating(hold_rec("held")).await
        }));
    }
    until("queue full", || sink.counters().queue_depth == 4).await;
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::QueueFull)
    );
    fs.release(Release::Ok);
    for w in waiting {
        assert!(w.await.unwrap().is_ok());
    }
}

#[tokio::test]
async fn a_pair_is_written_in_order_and_acked_once() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    let seq = sink
        .append_gating_pair(hold_rec("approved"), hold_rec("forward_started"))
        .await
        .unwrap();
    assert_eq!(seq, 3);
    assert_eq!(kinds(&fs), ["start", "approved", "forward_started"]);
    assert_eq!(
        fs.count("sync_data"),
        3,
        "the ack came after the second sync"
    );
}

#[tokio::test]
async fn a_failed_first_record_of_a_pair_fails_the_second_too() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_write([WriteAct::Err(libc::EIO)]);
    assert_eq!(
        sink.append_gating_pair(hold_rec("approved"), hold_rec("forward_started"))
            .await,
        Err(AppendError::Failed)
    );
    assert_eq!(kinds(&fs), ["start"], "forward_started was never written");
}

#[tokio::test]
async fn non_waiting_records_use_at_most_half_the_queue() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 8;
    p.write_timeout = Duration::from_secs(5);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let first = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("writer blocked", || fs.blocked() == 1).await;
    for _ in 0..20 {
        sink.append_non_waiting(hold_rec("completed"));
    }
    let c = sink.counters();
    assert_eq!(c.queue_depth, 4, "half of 8");
    assert_eq!(c.dropped, 16);
    assert_eq!(c.write_failures_non_waiting, 16);
    // Gating records still have their half.
    let mut gating = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&sink);
        gating.push(tokio::spawn(async move {
            s.append_gating(hold_rec("held")).await
        }));
    }
    until("gating queued", || sink.counters().queue_depth == 8).await;
    fs.release(Release::Ok);
    assert!(first.await.unwrap().is_ok());
    for g in gating {
        assert!(g.await.unwrap().is_ok());
    }
}

#[tokio::test]
async fn an_oversized_record_is_refused_before_it_is_queued() {
    let fs = MemFs::new();
    let mut p = params();
    p.max_record_bytes = 300;
    let sink = start(&fs, p);
    let calls = fs.calls().len();
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::TooLarge)
    );
    sink.append_non_waiting(hold_rec("completed"));
    assert_eq!(sink.counters().dropped, 1);
    assert_eq!(fs.calls().len(), calls);
}

#[tokio::test]
async fn seq_is_assigned_by_the_writer_in_queue_order() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    let n = Arc::new(AtomicU64::new(0));
    let mut hs = Vec::new();
    for _ in 0..8 {
        let (s, n) = (Arc::clone(&sink), Arc::clone(&n));
        hs.push(tokio::spawn(async move {
            let r = s.append_gating(hold_rec("held")).await.unwrap();
            n.fetch_add(1, Ordering::SeqCst);
            r
        }));
    }
    let mut got: Vec<u64> = Vec::new();
    for h in hs {
        got.push(h.await.unwrap());
    }
    got.sort_unstable();
    assert_eq!(got, (2..=9).collect::<Vec<_>>());
    assert_eq!(seqs(&fs), (1..=9).collect::<Vec<_>>());
}
