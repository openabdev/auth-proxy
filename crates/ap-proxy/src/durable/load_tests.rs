//! Hostile load at the seam (design section 10, stage 1 test 7): floods of gating records, denies
//! and oversized paths, with the sink failing, blocked and healthy. The assertions are the bounds
//! of 4A: queue memory, line size, prompt refusal once the sink is `Stuck`, the gating share, the
//! quota latch and the writer thread count. Nothing here touches a disk.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ap_core::audit::{AuditRec, HoldRec};

use super::fault::{MemFs, Release, SyncAct};
use super::record::{Pipeline, Record};
use super::writer_tests::{hold_rec, kinds, params, quiet, start, until};
use super::*;

fn long_path_rec(transition: &'static str, path_len: usize) -> Record {
    Record::from_hold(&HoldRec {
        request_id: "0123abcd0123abcd0123abcd0123abcd".into(),
        identity: "muse-pilot".into(),
        route: Some("discord".into()),
        method: "POST".into(),
        path: format!("/hold/{}", "a".repeat(path_len)),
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

fn deny(path_len: usize) -> Record {
    Record::from_deny(
        &AuditRec {
            identity: "muse-pilot".into(),
            session: None,
            generation: None,
            route: Some("discord".into()),
            method: "POST".into(),
            path: format!("/hold/{}", "b".repeat(path_len)),
            aws_target: Some("c".repeat(path_len)),
            decision: "deny",
            code: Some("no_grant".into()),
            status: 423,
            duration_ms: 1,
            bytes_sent: None,
        },
        Pipeline::Passthrough,
    )
    .unwrap()
}

fn longest_line(fs: &MemFs) -> usize {
    fs.files()
        .values()
        .flat_map(|d| {
            d.split(|b| *b == b'\n')
                .map(<[u8]>::len)
                .collect::<Vec<_>>()
        })
        .max()
        .unwrap_or(0)
}

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

#[tokio::test]
async fn a_stalled_writer_keeps_queue_memory_and_line_size_bounded_under_a_mixed_flood() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 32;
    p.max_record_bytes = 1024;
    p.write_timeout = Duration::from_millis(100);
    let (cap, max) = (p.channel_capacity, p.max_record_bytes);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    sink.append_non_waiting(hold_rec("completed"));
    until("writer blocked", || fs.blocked() == 1).await;
    let tasks_before = alive_tasks();
    let mut worst = (0usize, 0usize);
    let t0 = Instant::now();
    for i in 0..3000usize {
        // Paths and targets far over the cap: the record cuts them, and the size check holds.
        let n = [10, 300, 5000, 100_000][i % 4];
        match i % 3 {
            0 => sink.append_deny(deny(n)),
            1 => sink.append_non_waiting(long_path_rec("completed", n)),
            _ => {
                let r = sink.append_gating(long_path_rec("held", n)).await;
                assert!(
                    r.is_err(),
                    "nothing can be acknowledged while the sync blocks"
                );
            }
        }
        let (len, bytes, _) = sink.stats();
        worst = (worst.0.max(len), worst.1.max(bytes));
    }
    // 1000 gating attempts at 100 ms each would take 100 s if every request waited its own timeout.
    assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", t0.elapsed());
    assert!(worst.0 <= cap, "queue length {} over {cap}", worst.0);
    assert!(
        worst.1 <= cap * max,
        "queue bytes {} over {}",
        worst.1,
        cap * max
    );
    let (_, _, writers) = sink.stats();
    assert_eq!(writers, 1, "exactly one writer thread");
    assert_eq!(alive_tasks(), tasks_before, "no task is left behind");
    fs.release(Release::Ok);
    until("queue drained", || sink.counters().queue_depth == 0).await;
    assert!(
        longest_line(&fs) <= max,
        "line of {} bytes over {max}",
        longest_line(&fs)
    );
    let c = sink.counters();
    assert!(c.dropped > 0, "{c:?}");
}

#[tokio::test]
async fn refusals_are_prompt_once_the_sink_is_stuck() {
    let fs = MemFs::new();
    let mut p = params();
    p.write_timeout = Duration::from_millis(150);
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    // The first request pays the wait and times out; the sink is then `Stuck`.
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Timeout)
    );
    assert_eq!(sink.health(), Health::Stuck);
    let t0 = Instant::now();
    for _ in 0..500 {
        assert_eq!(
            sink.append_gating(hold_rec("held")).await,
            Err(AppendError::Refused(Health::Stuck))
        );
        assert_eq!(
            sink.append_gating_pair(hold_rec("approved"), hold_rec("forward_started"))
                .await,
            Err(AppendError::Refused(Health::Stuck))
        );
    }
    assert!(
        t0.elapsed() < Duration::from_millis(150),
        "1000 refusals took {:?}: no wait per request",
        t0.elapsed()
    );
    assert_eq!(fs.blocked(), 1, "still one blocked call, never a second");
    fs.release(Release::Ok);
}

#[tokio::test]
async fn a_failing_sink_refuses_a_flood_at_once_and_starts_no_second_writer() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = Duration::from_secs(3600);
    let sink = start(&fs, p);
    fs.fail_syncs_forever(libc::EIO);
    assert_eq!(
        sink.append_gating(hold_rec("held")).await,
        Err(AppendError::Failed)
    );
    let tasks = alive_tasks();
    let t0 = Instant::now();
    for i in 0..5000usize {
        let r = sink.append_gating(long_path_rec("held", i % 700)).await;
        assert!(matches!(r, Err(AppendError::Refused(_))), "{r:?}");
        sink.append_deny(deny(50));
        sink.append_non_waiting(hold_rec("completed"));
    }
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let (len, _, writers) = sink.stats();
    assert_eq!(len, 0, "nothing queues behind a failed sink");
    assert_eq!(writers, 1);
    assert_eq!(alive_tasks(), tasks);
}

#[tokio::test]
async fn a_healthy_sink_under_a_flood_writes_only_whole_bounded_lines() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 4096;
    p.max_record_bytes = 1024;
    let max = p.max_record_bytes;
    let sink = start(&fs, p);
    for i in 0..600usize {
        sink.append_deny(deny([5, 400, 9000][i % 3]));
        sink.append_non_waiting(long_path_rec("completed", [5, 400, 9000][i % 3]));
    }
    for i in 0..50usize {
        sink.append_gating(long_path_rec("held", [5, 400, 9000][i % 3]))
            .await
            .unwrap();
    }
    assert!(sink.shutdown().await);
    assert!(longest_line(&fs) <= max, "{}", longest_line(&fs));
    // Every line is whole JSON: a record is never cut mid-line by the cap.
    for l in fs.lines() {
        assert!(serde_json::from_str::<serde_json::Value>(&l).is_ok(), "{l}");
    }
    assert_eq!(sink.stats().2, 1);
}

#[tokio::test]
async fn non_waiting_records_cannot_fill_the_gating_share() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 16;
    let sink = start(&fs, p);
    fs.script_sync([SyncAct::Block]);
    sink.append_non_waiting(hold_rec("completed"));
    until("writer blocked", || fs.blocked() == 1).await;
    for _ in 0..10_000 {
        sink.append_non_waiting(hold_rec("completed"));
    }
    let (len, _, _) = sink.stats();
    assert!(len <= 8, "non-waiting used {len} of 16 slots");
    // Gating still finds room: it waits for the stalled writer and times out, never `QueueFull`.
    for _ in 0..4 {
        let sink2 = Arc::clone(&sink);
        let r = sink2.append_gating(hold_rec("held")).await;
        assert_ne!(r, Err(AppendError::QueueFull));
    }
    fs.release(Release::Ok);
}

#[tokio::test]
async fn the_quota_latches_under_a_flood_and_nothing_is_deleted() {
    let fs = MemFs::new();
    let mut p = params();
    p.channel_capacity = 256;
    p.max_total_bytes = 6000;
    let (notice, notices) = {
        let n = Arc::new(AtomicU64::new(0));
        let n2 = Arc::clone(&n);
        let f: Notice = Arc::new(move |_| {
            n2.fetch_add(1, Ordering::SeqCst);
        });
        (f, n)
    };
    let sink = DurableSink::start(Box::new(fs.clone()), p, notice).unwrap();
    for i in 0..400usize {
        let _ = sink.append_gating(long_path_rec("held", i % 300)).await;
        sink.append_deny(deny(40));
    }
    assert_eq!(sink.health(), Health::Quota);
    let total = |fs: &MemFs| fs.files().values().map(|d| d.len()).sum::<usize>();
    let at_latch = total(&fs);
    assert!(at_latch <= 6000, "{at_latch} over the cap");
    // The seam now reports lots of space; the latch holds and nothing more is written.
    fs.set_free_space(u64::MAX);
    for _ in 0..200 {
        assert_eq!(
            sink.append_gating(hold_rec("held")).await,
            Err(AppendError::Refused(Health::Quota))
        );
        sink.append_deny(deny(40));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(total(&fs), at_latch);
    assert_eq!(fs.files().len(), 1, "nothing deleted, nothing added");
    assert_eq!(notices.load(Ordering::SeqCst), 1, "one stderr line");
    let k = kinds(&fs);
    assert!(!k.contains(&"gap".to_string()), "a quota is not a gap");
    let _ = quiet();
}
