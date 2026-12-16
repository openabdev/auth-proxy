//! Real kernel faults where they are real (design section 10, test 2): `RLIMIT_FSIZE` with
//! `SIGXFSZ` ignored gives a short write and `EFBIG` on a regular file, and a tiny tmpfs gives
//! `ENOSPC` on `write`. Both run against the real file backend and need the `audit-failpoints`
//! build (the filesystem-type check is off). The tmpfs case needs a mount made by the caller:
//! it runs only when `AP_TEST_TMPFS_DIR` names a writable directory on a small tmpfs, and
//! prints a visible skip otherwise. The tests never call sudo.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::fs::FsBackend;
use super::record::Record;
use super::writer_tests::hold_rec;
use super::*;
use crate::test_support::Scratch;

const CHILD: &str = "AP_RLIMIT_CHILD_DIR";

fn params() -> Params {
    Params {
        channel_capacity: 64,
        write_timeout: Duration::from_secs(2),
        retry: Duration::from_millis(50),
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

fn open(dir: &Path) -> Arc<DurableSink> {
    let b = FsBackend::open(dir.to_str().unwrap()).expect("backend opens");
    DurableSink::start(Box::new(b), params(), Arc::new(|_| {})).expect("sink starts")
}

fn segments(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("audit."))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

fn total(dir: &Path) -> usize {
    segments(dir).iter().map(|(_, d)| d.len()).sum()
}

async fn healthy(sink: &DurableSink) {
    for _ in 0..300 {
        if sink.health() == Health::Healthy {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never healthy: {:?}", sink.health());
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The body of the child process: the limit applies to this process only.
fn rlimit_child(dir: PathBuf) {
    // SAFETY: ignoring a signal in our own process.
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    runtime().block_on(async {
        let sink = open(&dir);
        assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(2));
        let size = total(&dir);
        let line = size
            - segments(&dir)[0]
                .1
                .split(|b| *b == b'\n')
                .next()
                .unwrap()
                .len()
            - 1;
        // Room for half of the next line: the kernel writes it short, then answers EFBIG.
        let lim = libc::rlimit {
            rlim_cur: (size + line / 2) as libc::rlim_t,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: setrlimit with a valid struct.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &lim) }, 0);
        assert_eq!(
            sink.append_gating(hold_rec("approved")).await,
            Err(AppendError::Failed)
        );
        assert_eq!(sink.last_error(), ErrorClass::Write);
        let segs = segments(&dir);
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].1.len(), size + line / 2, "a real short write");
        assert_ne!(segs[0].1.last(), Some(&b'\n'), "the torn line stays");
        // The sink recovers by itself into a new segment, which starts at offset 0.
        healthy(&sink).await;
        assert_eq!(sink.append_gating(hold_rec("held")).await, Ok(5));
        let segs = segments(&dir);
        assert_eq!(segs.len(), 2);
        let gap: serde_json::Value =
            serde_json::from_slice(segs[1].1.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!(gap["kind"], "gap");
        assert_eq!(gap["reason"], "write");
        assert_eq!(gap["errno"], libc::EFBIG);
        assert_eq!(gap["seq"], 4);
        assert_eq!(gap["lost_from_seq"], 3);
        assert_eq!(gap["last_durable_seq"], 2);
        let _ = Record::start("none");
    });
}

#[test]
fn rlimit_fsize_gives_a_real_short_write_and_efbig() {
    if let Ok(d) = std::env::var(CHILD) {
        rlimit_child(PathBuf::from(d));
        return;
    }
    let s = Scratch::new("rlimit");
    let dir = s.path().canonicalize().unwrap().join("audit");
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "durable::real_fault_tests::rlimit_fsize_gives_a_real_short_write_and_efbig",
            "--test-threads=1",
        ])
        .env(CHILD, &dir)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child failed:\n{text}");
    assert!(text.contains("1 passed"), "child ran no test:\n{text}");
}

#[tokio::test]
async fn a_full_tmpfs_gives_a_real_enospc_on_write() {
    let Some(base) = std::env::var_os("AP_TEST_TMPFS_DIR") else {
        eprintln!("SKIP a_full_tmpfs_gives_a_real_enospc_on_write: AP_TEST_TMPFS_DIR is not set (needs a 64k tmpfs mounted by the caller)");
        return;
    };
    let dir = PathBuf::from(base).join(format!("audit-{}", std::process::id()));
    let sink = open(&dir);
    let mut acked = vec![1u64];
    let mut failed = false;
    for i in 0..400u32 {
        let mut r = hold_rec("held");
        // A little variety so the lines are not identical.
        if i % 2 == 0 {
            r = hold_rec("approved");
        }
        match sink.append_gating(r).await {
            Ok(seq) => acked.push(seq),
            Err(AppendError::Failed) => {
                failed = true;
                break;
            }
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert!(failed, "64k never filled");
    assert_eq!(sink.last_error(), ErrorClass::Enospc);
    assert_ne!(sink.health(), Health::Healthy);
    // Everything that was acknowledged is in the files, in order.
    let mut seqs = Vec::new();
    for (_, d) in segments(&dir) {
        for l in String::from_utf8_lossy(&d).lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(l) {
                if let Some(s) = v["seq"].as_u64() {
                    seqs.push(s);
                }
            }
        }
    }
    for a in &acked {
        assert!(seqs.contains(a), "acknowledged seq {a} missing");
    }
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Test 10 (section 10): the latency `per_record` adds to a gating append on the real disk. Run by
/// hand on the stated Linux disk (`cargo test --release ... -- --ignored --nocapture latency`);
/// it prints p50, p99 and max and asserts nothing about them (no threshold is promised).
#[tokio::test]
#[ignore = "measurement, run by hand on the target disk"]
async fn per_record_latency_measurement() {
    let s = Scratch::new("latency");
    let dir = std::env::var_os("AP_TEST_LATENCY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| s.path().canonicalize().unwrap())
        .join(format!("audit-{}", std::process::id()));
    let sink = open(&dir);
    let n = 2000usize;
    let mut us = Vec::with_capacity(n);
    for _ in 0..n {
        let t = std::time::Instant::now();
        sink.append_gating(hold_rec("held")).await.unwrap();
        us.push(t.elapsed().as_micros() as u64);
    }
    us.sort_unstable();
    let pick = |q: f64| us[((us.len() as f64 * q) as usize).min(us.len() - 1)];
    println!(
        "per_record latency over {n} appends: p50 {} us, p99 {} us, max {} us",
        pick(0.50),
        pick(0.99),
        us[us.len() - 1]
    );
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
}
