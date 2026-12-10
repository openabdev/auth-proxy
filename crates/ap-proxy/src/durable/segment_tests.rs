//! Segments (design section 10, stage 1 test 3): creation, one segment per boot, the tail of a
//! killed boot, and a crash after each namespace step with a restart that finds every acknowledged
//! record. The reader here follows 7.2: list all segments, parse the lines, skip a torn one.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use super::fault::{Call, MemFs, SyncAct, WriteAct};
use super::writer_tests::{hold_rec, kinds, params, quiet, start};
use super::*;

/// `(boot, seq)` of every parsable record in `files`, the 7.2 reader's view.
fn read_all(files: &BTreeMap<String, Vec<u8>>) -> BTreeSet<(String, u64)> {
    let mut out = BTreeSet::new();
    for data in files.values() {
        for line in String::from_utf8_lossy(data).lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                if let (Some(b), Some(s)) = (v["boot"].as_str(), v["seq"].as_u64()) {
                    out.insert((b.to_string(), s));
                }
            }
        }
    }
    out
}

#[tokio::test]
async fn the_first_segment_is_created_exclusively_and_named_for_seq_1() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    let files = fs.files();
    assert_eq!(files.len(), 1);
    let name = files.keys().next().unwrap();
    assert_eq!(
        name,
        &format!("audit.{}.00000000000000000001.jsonl", sink.boot())
    );
    assert_eq!(sink.boot().len(), 16);
    // A name that already exists is a startup error, and nothing was written to it.
    let fs2 = MemFs::new();
    fs2.script_create([Err(libc::EEXIST)]);
    let err = DurableSink::start(Box::new(fs2.clone()), params(), quiet())
        .err()
        .expect("startup refuses");
    assert_eq!(err, fs::StartupError::SegmentExists);
    assert_eq!(fs2.count("write"), 0);
}

#[tokio::test]
async fn startup_failures_at_each_step_are_errors() {
    type Arm = fn(&MemFs);
    let cases: [(&str, Arm); 3] = [
        ("dir sync", |fs| fs.script_sync_dir([Err(libc::EIO)])),
        ("first write", |fs| {
            fs.script_write([WriteAct::Err(libc::EIO)])
        }),
        ("first sync", |fs| fs.script_sync([SyncAct::Err(libc::EIO)])),
    ];
    for (what, arm) in cases {
        let fs = MemFs::new();
        arm(&fs);
        let r = DurableSink::start(Box::new(fs.clone()), params(), quiet());
        assert!(r.is_err(), "{what}");
    }
}

#[tokio::test]
async fn a_restart_starts_a_new_segment_and_never_writes_the_old_one() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    sink.append_gating(hold_rec("held")).await.unwrap();
    assert!(sink.shutdown().await);
    let before = fs.files();
    assert_eq!(before.len(), 1);
    let old_name = before.keys().next().unwrap().clone();

    let fs2 = MemFs::with_files(before.clone());
    let sink2 = start(&fs2, params());
    sink2.append_gating(hold_rec("held")).await.unwrap();
    assert!(sink2.shutdown().await);
    assert_ne!(sink.boot(), sink2.boot());
    let after = fs2.files();
    assert_eq!(after.len(), 2);
    assert_eq!(
        after[&old_name], before[&old_name],
        "the old file is untouched"
    );
    // The new boot created exactly one new name, and every write went to it.
    let creates: Vec<String> = fs2
        .calls()
        .iter()
        .filter_map(|c| match c {
            Call::Create(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(creates.len(), 1);
    assert_ne!(creates[0], old_name);
    // prev_tail of a cleanly ended boot is clean; the first boot had none.
    let start1: serde_json::Value =
        serde_json::from_slice(before[&old_name].split(|b| *b == b'\n').next().unwrap()).unwrap();
    assert_eq!(start1["prev_tail"], "none");
    let new_name = after.keys().find(|k| **k != old_name).unwrap();
    let start2: serde_json::Value =
        serde_json::from_slice(after[new_name].split(|b| *b == b'\n').next().unwrap()).unwrap();
    assert_eq!(start2["kind"], "start");
    assert_eq!(
        start2["seq"], 1,
        "seq restarts per boot; (boot, seq) is unique"
    );
    assert_eq!(start2["prev_tail"], "clean");
}

#[tokio::test]
async fn a_killed_boot_leaves_prev_tail_torn() {
    let fs = MemFs::new();
    let mut p = params();
    p.retry = std::time::Duration::from_secs(3600);
    let sink = start(&fs, p);
    // A short write, then the process dies: the torn line is on disk.
    fs.script_write([WriteAct::ShortThenErr(20, libc::EIO)]);
    assert!(sink.append_gating(hold_rec("held")).await.is_err());
    let on_disk = fs.files();
    let torn = on_disk.values().next().unwrap();
    assert_ne!(torn.last(), Some(&b'\n'));

    let fs2 = MemFs::with_files(on_disk.clone());
    let sink2 = start(&fs2, params());
    let v = fs2.records();
    let new_start = v
        .iter()
        .find(|r| r["kind"] == "start" && r["boot"] == sink2.boot())
        .unwrap();
    assert_eq!(new_start["prev_tail"], "torn");
    // The torn file stays as it is, as evidence.
    assert_eq!(fs2.files()[on_disk.keys().next().unwrap()], *torn);
}

#[tokio::test]
async fn an_empty_segment_from_a_crash_after_create_is_zero_records() {
    let fs = MemFs::new();
    fs.crash_after("create", 1);
    assert!(DurableSink::start(Box::new(fs.clone()), params(), quiet()).is_err());
    let lenient = fs.files();
    assert_eq!(lenient.len(), 1);
    assert!(lenient.values().next().unwrap().is_empty());
    let fs2 = MemFs::with_files(lenient.clone());
    let sink = start(&fs2, params());
    assert_eq!(fs2.files().len(), 2);
    assert!(read_all(&fs2.files()).contains(&(sink.boot().to_string(), 1)));
}

/// Crash after each namespace step of startup and of a recovery; restart; every record that was
/// acknowledged must be found by the reader in the image a crash leaves.
#[tokio::test]
async fn a_crash_after_each_step_loses_no_acknowledged_record() {
    // (kind, nth) of backend calls, counted from the start of the run.
    let points: Vec<(&'static str, usize)> = [
        ("create", 1),
        ("sync_dir", 1),
        ("write", 1),
        ("sync_data", 1),
        ("write", 2),
        ("sync_data", 2),
        ("write", 3),
        ("sync_data", 3),
        ("create", 2),
        ("sync_dir", 2),
        ("write", 4),
        ("sync_data", 4),
        ("write", 5),
        ("sync_data", 5),
    ]
    .into();
    for (kind, nth) in points {
        let fs = MemFs::new();
        fs.crash_after(kind, nth);
        // A sync error on the third durable sync forces a recovery, so create 2 / sync_dir 2 exist.
        fs.script_sync([SyncAct::Ok, SyncAct::Ok, SyncAct::Err(libc::EIO)]);
        let mut p = params();
        p.ready_after = std::time::Duration::from_millis(1);
        let mut acked: Vec<(String, u64)> = Vec::new();
        if let Ok(sink) = DurableSink::start(Box::new(fs.clone()), p, quiet()) {
            acked.push((sink.boot().to_string(), 1));
            for _ in 0..4 {
                match sink.append_gating(hold_rec("held")).await {
                    Ok(seq) => acked.push((sink.boot().to_string(), seq)),
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(60)).await,
                }
            }
            let _ = sink.shutdown().await;
        }
        // The strict image: only durable names, only synced bytes.
        let image = fs.crash_image();
        let found = read_all(&image);
        for a in &acked {
            assert!(
                found.contains(a),
                "after {kind} #{nth}: acknowledged {a:?} missing; image {image:?}"
            );
        }
        // Restart over the image: a new boot, a new segment, and the old files untouched.
        let fs2 = MemFs::with_files(image.clone());
        let sink2 = start(&fs2, params());
        let files = fs2.files();
        for (name, data) in &image {
            assert_eq!(files.get(name), Some(data), "{name} changed by the restart");
        }
        assert_eq!(files.len(), image.len() + 1);
        assert!(read_all(&files).contains(&(sink2.boot().to_string(), 1)));
        let _ = sink2.shutdown().await;
    }
}

#[tokio::test]
async fn an_acknowledged_record_is_in_a_file_whose_name_was_synced_first() {
    let fs = MemFs::new();
    let sink = start(&fs, params());
    sink.append_gating(hold_rec("held")).await.unwrap();
    // Everything acknowledged is in the strict crash image: name synced, bytes synced.
    let image = fs.crash_image();
    assert_eq!(read_all(&image).len(), 2);
    assert_eq!(kinds(&fs), ["start", "held"]);
}
