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
        group_commit: false,
        group_commit_max_ms: 5,
        max_segment_bytes: 67_108_864,
        shutdown_grace: Duration::from_millis(300),
        ready_writes: 3,
        ready_after: Duration::from_millis(100),
    }
}

#[test]
fn params_from_config_maps_audit_fields() {
    let mut audit = ap_core::config::Audit::default();
    audit.fsync = Some(ap_core::config::AuditFsync::GroupCommit);
    audit.group_commit_max_ms = 25;
    audit.max_segment_bytes = 2048;
    let p = Params::from_config(&audit);
    assert!(p.group_commit);
    assert_eq!(p.group_commit_max_ms, 25);
    assert_eq!(p.max_segment_bytes, 2048);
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

// ---------------------------------------------------------------- recovery (4.4, 8.3)

fn gap_of(fs: &MemFs) -> serde_json::Value {
    fs.records()
        .into_iter()
        .find(|v| v["kind"] == "gap")
        .expect("a gap record")
}

#[tokio::test]
async fn gap_arithmetic_after_a_sync_error_and_no_sync_retry_on_the_failed_descriptor() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(2)); // N = 2
    let first_segment: String = fs.files().keys().next().unwrap().clone();
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert_eq!(
        sink.append_gating(hold_rec("approved")).await, // seq 3 = M, not durable
        Err(AppendError::Failed)
    );
    until("gap written", || sink.counters().gaps == 1).await;
    let gap = gap_of(&fs);
    assert_eq!(gap["seq"], 4, "the gap has seq M + 1");
    assert_eq!(gap["last_durable_seq"], 2);
    assert_eq!(gap["lost_from_seq"], 3, "N + 1");
    assert_eq!(gap["lost_to_seq"], 3, "M");
    assert_eq!(gap["reason"], "fsync");
    assert_eq!(gap["errno"], libc::EIO);
    assert_eq!(gap["prev_segment"], first_segment.as_str());
    // The new segment is named for first_seq = M + 1 and holds the gap first.
    let files = fs.files();
    assert_eq!(files.len(), 2);
    let new = files.keys().find(|k| **k != first_segment).unwrap();
    assert!(new.ends_with(".00000000000000000004.jsonl"), "{new}");
    // No sync_data on the failed descriptor after its error: the next sync comes after a create.
    let calls = fs.calls();
    let failed_at = calls
        .iter()
        .enumerate()
        .filter(|(_, c)| **c == Call::SyncData)
        .map(|(i, _)| i)
        .nth(2)
        .expect("the failing sync_data");
    let after = &calls[failed_at + 1..];
    let create = after
        .iter()
        .position(|c| matches!(c, Call::Create(_)))
        .expect("a new segment is created");
    assert!(
        !after[..create].contains(&Call::SyncData),
        "sync_data retried on the failed descriptor: {after:?}"
    );
    // Directory synced before the gap is written; the gap is synced.
    let sd = after.iter().position(|c| *c == Call::SyncDir).unwrap();
    let w = after
        .iter()
        .position(|c| matches!(c, Call::Write(..)))
        .unwrap();
    assert!(create < sd && sd < w);
    // The first record after the gap is M + 2.
    until("healthy for gating", || sink.health() == Health::Healthy).await;
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(5));
}

#[tokio::test]
async fn a_write_error_gap_has_reason_write_and_enospc_has_its_own() {
    for (errno, reason) in [(libc::EIO, "write"), (libc::ENOSPC, "enospc")] {
        let fs = MemFs::new();
        let sink = start(&fs, params());
        fs.script_write([WriteAct::Err(errno)]);
        assert!(sink.append_gating(hold_rec("held")).await.is_err());
        until("gap", || sink.counters().gaps == 1).await;
        let g = gap_of(&fs);
        assert_eq!(g["reason"], reason);
        assert_eq!(g["errno"], errno);
        assert_eq!(g["last_durable_seq"], 1);
        assert_eq!(g["lost_to_seq"], 2);
    }
}

#[tokio::test]
async fn recovery_needs_no_traffic_and_gating_waits_for_the_readiness_rule() {
    let fs = MemFs::new();
    let mut p = params();
    p.ready_after = Duration::from_millis(400);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    // No further request: the writer's own timer writes the gap.
    until("gap without traffic", || sink.counters().gaps == 1).await;
    // The gap is durable, but gating stays refused until 3 writes or ready_after.
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Refused(Health::Recovering))
    );
    until("ready after the wait", || sink.health() == Health::Healthy).await;
    assert!(sink.append_gating(hold_rec("held")).await.is_ok());
}

#[tokio::test]
async fn three_further_durable_writes_end_the_readiness_wait_early() {
    let fs = MemFs::new();
    let mut p = params();
    p.ready_after = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    until("gap", || sink.counters().gaps == 1).await;
    assert_eq!(sink.health(), Health::Recovering);
    for _ in 0..3 {
        sink.append_non_waiting(hold_rec("completed"));
    }
    until("healthy by writes", || sink.health() == Health::Healthy).await;
    assert!(sink.append_gating(hold_rec("held")).await.is_ok());
}

#[tokio::test]
async fn failed_recovery_attempts_repeat_until_the_disk_works() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    // Two creates fail (disk full), the third works.
    fs.script_create([Err(libc::ENOSPC), Err(libc::ENOSPC)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    until("gap after retries", || sink.counters().gaps == 1).await;
    assert!(fs.count("create") >= 4, "start + 2 failed + 1 good");
    assert_eq!(gap_of(&fs)["lost_to_seq"], 2);
}

#[tokio::test]
async fn a_name_collision_during_recovery_keeps_the_sink_failed_until_restart() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    fs.script_create([Err(libc::EEXIST)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sink.health(), Health::Failed);
    let creates = fs.count("create");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fs.count("create"), creates, "no further attempt");
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Refused(Health::Failed))
    );
    assert_eq!(sink.counters().gaps, 0);
}

#[tokio::test]
async fn a_directory_sync_failure_leaves_the_new_name_tried_and_the_sink_failed() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    fs.script_sync_dir([Err(libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    // The next attempt finds its own half-made segment: EEXIST, Failed until restart.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sink.health(), Health::Failed);
    assert_eq!(sink.counters().gaps, 0);
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_failed_sink_to_recover() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    let t0 = Instant::now();
    assert!(sink.shutdown().await);
    assert!(t0.elapsed() < Duration::from_millis(200));
}

// ---------------------------------------------------------------- quota latch (4A item 3)

async fn size_of_start_and_held() -> (u64, u64) {
    // A dry run on a scratch backend measures the start line and one held line.
    let fs = MemFs::new();
    let sink = DurableSink::start(Box::new(fs.clone()), params(), quiet()).unwrap();
    let start_len = fs.files().values().next().unwrap().len() as u64;
    sink.append_gating(hold_rec("held")).await.unwrap();
    let total = fs.files().values().next().unwrap().len() as u64;
    (start_len, total - start_len)
}

fn counting_notice() -> (Notice, Arc<AtomicU64>) {
    let n = Arc::new(AtomicU64::new(0));
    let n2 = Arc::clone(&n);
    let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let l2 = Arc::clone(&lines);
    let notice: Notice = Arc::new(move |m: &str| {
        n2.fetch_add(1, Ordering::SeqCst);
        l2.lock().unwrap().push(m.to_string());
    });
    (notice, n)
}

#[tokio::test]
async fn the_quota_refuses_the_next_record_with_no_seq_no_gap_and_one_stderr_line() {
    let (start_len, held_len) = size_of_start_and_held().await;
    let fs = MemFs::new();
    let mut p = params();
    // Room for the start record and two held records, with a few bytes of slack for digits.
    p.max_total_bytes = start_len + 2 * held_len + 10;
    let (notice, notices) = counting_notice();
    let sink = DurableSink::start(Box::new(fs.clone()), p, notice).unwrap();
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(2));
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(3));
    let bytes_before = fs.files().values().map(|d| d.len()).sum::<usize>();
    let calls_before = fs.calls().len();
    // The third does not fit: refused, latched, nothing written, no seq taken.
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Refused(Health::Quota))
    );
    assert_eq!(sink.health(), Health::Quota);
    assert_eq!(sink.last_error(), ErrorClass::Quota);
    assert_eq!(
        fs.files().values().map(|d| d.len()).sum::<usize>(),
        bytes_before
    );
    assert_eq!(
        fs.count("write"),
        3,
        "start + two held; nothing for the refused one"
    );
    assert_eq!(
        fs.calls().len(),
        calls_before,
        "no backend call for the refused record"
    );
    assert_eq!(sink.counters().gaps, 0);
    assert_eq!(sink.last_durable_seq(), 3);
    assert_eq!(notices.load(Ordering::SeqCst), 1);
    // The latch holds after the seam reports plenty of space, and for many later requests.
    fs.set_free_space(u64::MAX);
    tokio::time::sleep(Duration::from_millis(150)).await;
    for _ in 0..10 {
        assert_eq!(
            sink.append_gating(hold_rec("held")).await,
            Err(AppendError::Refused(Health::Quota))
        );
        sink.append_non_waiting(hold_rec("completed"));
        assert_eq!(
            sink.append_gating_pair(hold_rec("approved"), hold_rec("forward_started"))
                .await,
            Err(AppendError::Refused(Health::Quota))
        );
    }
    assert_eq!(sink.health(), Health::Quota);
    assert_eq!(
        fs.files().values().map(|d| d.len()).sum::<usize>(),
        bytes_before
    );
    assert_eq!(
        notices.load(Ordering::SeqCst),
        1,
        "the stderr line is printed once"
    );
    // Seqs are contiguous: the refused record left no hole and no gap.
    assert_eq!(seqs(&fs), [1, 2, 3]);
    assert_eq!(kinds(&fs), ["start", "held", "held"]);
    assert_eq!(fs.files().len(), 1, "nothing was deleted or added");
}

#[tokio::test]
async fn a_record_that_exactly_fits_is_written() {
    let (start_len, held_len) = size_of_start_and_held().await;
    let fs = MemFs::new();
    let mut p = params();
    p.max_total_bytes = start_len + held_len + 5; // the held line may differ by a digit or two
    let sink = start(&fs, p);
    assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(2));
    assert_eq!(sink.health(), Health::Healthy);
}

#[tokio::test]
async fn queued_jobs_are_failed_and_non_waiting_ones_dropped_when_the_quota_trips() {
    let (start_len, held_len) = size_of_start_and_held().await;
    let fs = MemFs::new();
    let mut p = params();
    p.write_timeout = Duration::from_secs(5);
    p.max_total_bytes = start_len + held_len + 5;
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    let first = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("blocked", || fs.blocked() == 1).await;
    sink.append_non_waiting(hold_rec("completed"));
    let second = {
        let s = Arc::clone(&sink);
        tokio::spawn(async move { s.append_gating(hold_rec("held")).await })
    };
    until("queued", || sink.counters().queue_depth == 2).await;
    fs.release(Release::Ok);
    assert_eq!(first.await.unwrap(), Ok(2));
    assert_eq!(
        second.await.unwrap(),
        Err(AppendError::Refused(Health::Quota))
    );
    assert_eq!(sink.health(), Health::Quota);
    assert!(sink.counters().dropped >= 1);
}

#[tokio::test]
async fn a_restart_at_the_cap_exits_and_a_restart_after_removing_segments_starts() {
    let (start_len, held_len) = size_of_start_and_held().await;
    let fs = MemFs::new();
    let mut p = params();
    p.max_total_bytes = start_len + held_len + 5;
    let sink = start(&fs, p.clone());
    assert!(sink.append_gating(hold_rec("held")).await.is_ok());
    let _ = sink.append_gating(hold_rec("held")).await;
    assert_eq!(sink.health(), Health::Quota);
    assert!(sink.shutdown().await);
    let files = fs.files();
    // The directory still holds about the cap: startup refuses with the fixed error.
    let mut full = p.clone();
    full.max_total_bytes = files.values().map(|d| d.len() as u64).sum();
    let fs2 = MemFs::with_files(files.clone());
    assert_eq!(
        DurableSink::start(Box::new(fs2.clone()), full, quiet()).err(),
        Some(fs::StartupError::QuotaReached)
    );
    assert_eq!(fs2.files(), files, "a refused start writes nothing");
    assert_eq!(fs2.count("create"), 0);
    // The operator ships and removes the closed segments, then restarts: a new segment.
    let fs3 = MemFs::with_files(Default::default());
    let sink3 = DurableSink::start(Box::new(fs3.clone()), p, quiet()).unwrap();
    assert_eq!(sink3.health(), Health::Healthy);
    assert_eq!(fs3.files().len(), 1);
    assert_eq!(sink3.append_gating(hold_rec("held")).await, Ok(2));
}

#[tokio::test]
async fn a_gap_that_does_not_fit_latches_the_quota_instead_of_failing() {
    let (start_len, held_len) = size_of_start_and_held().await;
    let fs = MemFs::new();
    let mut p = params();
    p.max_total_bytes = start_len + held_len + 20; // no room for a gap after one failed record
    let (notice, notices) = counting_notice();
    let sink = DurableSink::start(Box::new(fs.clone()), p, notice).unwrap();
    fs.script_sync([SyncAct::Err(libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    until("quota latched", || sink.health() == Health::Quota).await;
    assert_eq!(notices.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs.files().len(),
        1,
        "no new segment for a gap that cannot be written"
    );
    assert_eq!(sink.counters().gaps, 0);
    // No retry loop: the backend sees no more calls.
    let n = fs.calls().len();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(fs.calls().len(), n);
}

// ---------------------------------------------------------------- deny bucket (4A item 2)

fn deny_rec() -> Record {
    use ap_core::audit::AuditRec;
    Record::from_deny(
        &AuditRec {
            identity: "muse-pilot".into(),
            session: None,
            generation: None,
            route: Some("discord".into()),
            method: "POST".into(),
            path: "/hold/ok".into(),
            aws_target: None,
            decision: "deny",
            code: Some("no_grant".into()),
            status: 423,
            duration_ms: 1,
            bytes_sent: None,
        },
        record::Pipeline::Passthrough,
    )
    .unwrap()
}

#[tokio::test]
async fn a_deny_flood_is_bounded_by_the_bucket_and_summarised_once() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 4096;
    let sink = start(&fs, p);
    for _ in 0..1000 {
        sink.append_deny(deny_rec());
    }
    // The bucket let about 400 through and counted the rest, without waiting or failing.
    let c = sink.counters();
    assert!(
        c.deny_rate_limited >= 590 && c.deny_rate_limited <= 600,
        "{c:?}"
    );
    assert!(sink.shutdown().await);
    let k = kinds(&fs);
    let denies = k.iter().filter(|x| *x == "deny").count();
    assert!((400..=410).contains(&denies), "{denies}");
    // One summary at shutdown, carrying the count the bucket suppressed.
    let sums: Vec<_> = fs
        .records()
        .into_iter()
        .filter(|v| v["kind"] == "deny_rate_limited")
        .collect();
    assert_eq!(sums.len(), 1, "{k:?}");
    assert_eq!(sums[0]["count"].as_u64().unwrap(), c.deny_rate_limited);
}

#[tokio::test]
async fn a_deny_flood_cannot_make_gating_records_fail_with_channel_full() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    fs.script_sync([SyncAct::Block]);
    // The writer takes the first job and blocks in `sync_data`; the rest queue up.
    sink.append_non_waiting(hold_rec("completed"));
    until("writer blocked", || fs.blocked() == 1).await;
    for _ in 0..500 {
        sink.append_deny(deny_rec());
    }
    let c = sink.counters();
    assert!(c.queue_depth <= 8, "non-waiting stays within half: {c:?}");
    // A gating record still finds a slot: it waits and times out, it is not refused as full.
    let r = sink.append_gating(hold_rec("held")).await;
    assert_eq!(r, Err(AppendError::Timeout));
    fs.release(Release::Ok);
}

#[tokio::test]
async fn timed_out_job_keeps_health_stuck_regardless_of_clock_granularity_and_clears_when_done() {
    // Even with a huge write_timeout (so mono_ms age is well below it), marking a job timed out
    // keeps the sink Stuck until the writer finishes that job, and a late mark_timed_out after
    // completion never re-sticks the sink.
    let fs = MemFs::new();
    let mut p = params();
    p.write_timeout = Duration::from_secs(60);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);

    let (tx, _rx) = tokio::sync::oneshot::channel();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let id1 = sink
        .shared
        .enqueue_gating(vec![writer::Job {
            id: 0,
            rec: hold_rec("held"),
            class: writer::Class::Gating,
            ack: Some(tx),
            cancel,
            enq_ms: 0,
        }])
        .unwrap();
    until("writer blocked", || fs.blocked() == 1).await;
    assert_eq!(sink.health(), Health::Healthy);

    sink.shared.mark_timed_out(id1);
    assert_eq!(sink.health(), Health::Stuck);
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Refused(Health::Stuck))
    );

    fs.release(Release::Ok);
    until("healthy again", || sink.health() == Health::Healthy).await;

    // A stale timeout call for an already-completed job is a no-op.
    sink.shared.mark_timed_out(id1);
    assert_eq!(sink.health(), Health::Healthy);
}

#[tokio::test]
async fn short_timeout_always_reads_stuck_immediately_after_timeout() {
    for _ in 0..15 {
        let fs = MemFs::new();
        let mut p = params();
        p.write_timeout = Duration::from_millis(20);
        let sink = start(&fs, p);
        fs.script_sync([SyncAct::Block]);
        assert_eq!(
            sink.append_gating(hold_rec("held")).await,
            Err(AppendError::Timeout)
        );
        assert_eq!(sink.health(), Health::Stuck);
        fs.release(Release::Ok);
    }
}
