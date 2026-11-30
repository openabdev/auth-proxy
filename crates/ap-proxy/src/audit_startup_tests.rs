//! Startup of `audit.mode = "fail_closed"` (design 4.8, section 10 test 1): every rejection makes
//! `run` return 2 and nothing listens, in the passthrough profile and in the sidecar profile, and a
//! good directory gives a durable `start` record before the listener accepts.
//!
//! Real-directory cases need the test-only `audit-failpoints` feature, which turns off the
//! filesystem-type check so a scratch directory on any host works.

use super::*;
use crate::durable::fs::StartupError;
use crate::test_support::Scratch;

const KEY_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A free loopback port, released again.
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pt_config(port: u16, audit: &str) -> String {
    format!(
        r#"version = 1

[listen]
proxy = "127.0.0.1:{port}"

[passthrough]
public_authority = "gate.example.test"

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{KEY_SHA}"

[[route]]
name = "discord"
host = "api.up.test"
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/v1/"]

{audit}
"#
    )
}

fn sidecar_config(port: u16, audit: &str) -> String {
    let text = crate::test_support::policy_text(KEY_SHA, 8443);
    let text = text.replace(crate::test_support::LISTEN, &format!("127.0.0.1:{port}"));
    format!("{text}\n{audit}\n")
}

fn fc(dir: &str, extra: &str) -> String {
    format!(
        "[audit]\nmode = \"fail_closed\"\nsink = \"file\"\ndir = \"{dir}\"\nfsync = \"per_record\"\nshutdown_grace_ms = 200\n{extra}"
    )
}

fn opts(s: &Scratch, config: std::path::PathBuf, netfilter: Option<NetfilterOpts>) -> Options {
    Options {
        config,
        session_socket: s.path().join("s.sock"),
        admin_socket: s.path().join("a.sock"),
        secret_root: s.path().join("secrets"),
        token_dir: s.path().join("tokens"),
        expiry_store: None,
        netfilter,
    }
}

fn write_cfg(s: &Scratch, text: &str) -> std::path::PathBuf {
    let p = s.path().join("policy.toml");
    std::fs::write(&p, text).unwrap();
    p
}

fn nothing_listens(port: u16) {
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err(),
        "something listens on {port}"
    );
}

/// A scratch path canonical enough for the symlink-refusing walk (macOS /var is a symlink).
fn real(s: &Scratch) -> std::path::PathBuf {
    s.path().canonicalize().unwrap()
}

// ---- config level: no table, best_effort, and refusals that need no filesystem

#[tokio::test]
async fn fail_closed_with_stdout_or_without_a_dir_exits_2_and_listens_nowhere() {
    for audit in [
        "[audit]\nmode = \"fail_closed\"\n",
        "[audit]\nmode = \"fail_closed\"\nsink = \"stdout\"\nfsync = \"per_record\"\n",
        "[audit]\nmode = \"fail_closed\"\nsink = \"file\"\nfsync = \"per_record\"\n",
        "[audit]\nmode = \"fail_closed\"\nsink = \"file\"\ndir = \"/x\"\nfsync = \"none\"\n",
        "[audit]\nmode = \"fail_closed\"\nsink = \"file\"\ndir = \"relative\"\nfsync = \"per_record\"\n",
    ] {
        let s = Scratch::new("auditcfg");
        let port = free_port();
        let cfg = write_cfg(&s, &pt_config(port, audit));
        assert_eq!(run(opts(&s, cfg, None)).await, 2, "{audit}");
        nothing_listens(port);
    }
}

#[test]
fn best_effort_builds_no_sink() {
    let a = ap_core::config::Audit::default();
    assert!(durable::start_from_config(&a, None).unwrap().is_none());
    assert!(durable::start_from_config(&a, Some(0)).unwrap().is_none());
}

#[test]
fn the_declared_agent_uid_equal_to_ours_is_refused_before_the_filesystem_is_touched() {
    // SAFETY: a plain getter.
    let euid = unsafe { libc::geteuid() };
    let a = ap_core::config::Audit {
        mode: ap_core::config::AuditMode::FailClosed,
        sink: ap_core::config::AuditSinkKind::File,
        dir: Some("/nonexistent-parent/never/touched".into()),
        fsync: Some(ap_core::config::AuditFsync::PerRecord),
        ..Default::default()
    };
    assert_eq!(
        durable::start_from_config(&a, Some(euid)).err(),
        Some(StartupError::UidEqualsAgent)
    );
    // A different declared UID gets past that check and fails later: on the missing parent, or
    // on a non-Linux build without the failpoints feature.
    assert!(matches!(
        durable::start_from_config(&a, Some(euid.wrapping_add(1))).err(),
        Some(StartupError::DirOpen(_) | StartupError::UnsupportedPlatform)
    ));
}

#[tokio::test]
async fn the_sidecar_profile_refuses_when_the_proxy_runs_as_the_agent_uid() {
    let s = Scratch::new("audituid");
    let dir = real(&s).join("audit");
    let port = free_port();
    let cfg = write_cfg(&s, &sidecar_config(port, &fc(dir.to_str().unwrap(), "")));
    // SAFETY: a plain getter.
    let euid = unsafe { libc::geteuid() };
    let nf = NetfilterOpts {
        rules_status: s.path().join("r"),
        probe_status: s.path().join("p"),
        interval: std::time::Duration::from_secs(30),
        rules_uid: 0,
        probe_uid: euid,
    };
    assert_eq!(run(opts(&s, cfg, Some(nf))).await, 2);
    assert!(!dir.exists(), "refused before the directory is created");
    nothing_listens(port);
    assert!(!s.path().join("s.sock").exists());
}

// ---- a filesystem that is not supported

#[cfg(not(feature = "audit-failpoints"))]
#[tokio::test]
async fn an_unsupported_filesystem_exits_2() {
    // On Linux, tmpfs is refused when the host has one. Elsewhere every directory is refused.
    let base = if cfg!(target_os = "linux") {
        std::path::PathBuf::from("/dev/shm")
    } else {
        real(&Scratch::new("auditfs"))
    };
    if !base.is_dir() {
        eprintln!("skipped: no tmpfs on this host");
        return;
    }
    let dir = base.join(format!("ap-audit-fs-{}", std::process::id()));
    let s = Scratch::new("auditfs2");
    let port = free_port();
    let cfg = write_cfg(&s, &pt_config(port, &fc(dir.to_str().unwrap(), "")));
    let code = run(opts(&s, cfg, None)).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 2);
    nothing_listens(port);
}

// ---- real directories (filesystem check off)

#[cfg(feature = "audit-failpoints")]
mod real {
    use super::*;

    async fn exits_2(tag: &str, dir: &str, prep: impl FnOnce(&std::path::Path)) {
        let s = Scratch::new(tag);
        prep(&real(&s));
        let port = free_port();
        let cfg = write_cfg(&s, &pt_config(port, &fc(dir, "")));
        assert_eq!(run(opts(&s, cfg, None)).await, 2, "{tag}");
        nothing_listens(port);
    }

    #[tokio::test]
    async fn dir_not_a_directory_symlink_quota_and_lock_each_exit_2() {
        // dir is a regular file.
        let s = Scratch::new("auditfile");
        let file = real(&s).join("file");
        std::fs::write(&file, b"x").unwrap();
        exits_2("auditfile2", file.to_str().unwrap(), |_| {}).await;

        // A symlink in the walk.
        let s = Scratch::new("auditlink");
        let r = real(&s);
        std::fs::create_dir(r.join("real")).unwrap();
        std::os::unix::fs::symlink(r.join("real"), r.join("link")).unwrap();
        exits_2(
            "auditlink2",
            r.join("link").join("sub").to_str().unwrap(),
            |_| {},
        )
        .await;

        // The directory already holds max_total_bytes or more.
        let s = Scratch::new("auditquota");
        let d = real(&s).join("audit");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(
            d.join("audit.a.00000000000000000001.jsonl"),
            vec![b'x'; 2000],
        )
        .unwrap();
        let port = free_port();
        let cfg = write_cfg(
            &s,
            &pt_config(port, &fc(d.to_str().unwrap(), "max_total_bytes = 1000\n")),
        );
        assert_eq!(run(opts(&s, cfg, None)).await, 2);
        nothing_listens(port);
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            1,
            "a refused start creates no segment"
        );

        // The lock is held by another process (here another open file description).
        let s = Scratch::new("auditlock");
        let d = real(&s).join("audit");
        let _held = crate::durable::fs::FsBackend::open(d.to_str().unwrap()).unwrap();
        let port = free_port();
        let cfg = write_cfg(&s, &pt_config(port, &fc(d.to_str().unwrap(), "")));
        assert_eq!(run(opts(&s, cfg, None)).await, 2);
        nothing_listens(port);
    }

    #[tokio::test]
    async fn the_sidecar_profile_refuses_a_bad_directory_too() {
        let s = Scratch::new("auditsc");
        let file = real(&s).join("file");
        std::fs::write(&file, b"x").unwrap();
        let port = free_port();
        let cfg = write_cfg(&s, &sidecar_config(port, &fc(file.to_str().unwrap(), "")));
        assert_eq!(run(opts(&s, cfg, None)).await, 2);
        nothing_listens(port);
        assert!(!s.path().join("s.sock").exists());
    }

    /// The `start` record of the newest segment, once it exists.
    async fn start_record(dir: &std::path::Path) -> serde_json::Value {
        for _ in 0..300 {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten() {
                    if let Ok(t) = std::fs::read_to_string(e.path()) {
                        if let Some(l) = t.lines().next() {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(l) {
                                return v;
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("no start record appeared");
    }

    #[tokio::test]
    async fn a_good_directory_gives_a_durable_start_record_and_the_proxy_listens() {
        let s = Scratch::new("auditok");
        let dir = real(&s).join("audit");
        let port = free_port();
        let cfg = write_cfg(&s, &pt_config(port, &fc(dir.to_str().unwrap(), "")));
        let o = opts(&s, cfg, None);
        let task = tokio::spawn(run(o));
        let v = start_record(&dir).await;
        assert_eq!(v["kind"], "start");
        assert_eq!(v["seq"], 1);
        assert_eq!(v["mode"], "fail_closed");
        assert_eq!(v["prev_tail"], "none");
        // The proxy came up after the record: it accepts connections.
        let mut up = false;
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                up = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(up, "the proxy never listened");
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test]
    async fn the_sidecar_profile_starts_the_sink_and_keeps_serving() {
        let s = Scratch::new("auditsc2");
        let r = real(&s);
        let dir = r.join("audit");
        let tokens = r.join("tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        std::fs::write(
            tokens.join(ap_broker::expiry::FILE_NAME),
            "auth-proxy session expiry v1\n",
        )
        .unwrap();
        let port = free_port();
        let cfg = write_cfg(&s, &sidecar_config(port, &fc(dir.to_str().unwrap(), "")));
        let o = opts(&s, cfg, None);
        let task = tokio::spawn(run(o));
        let v = start_record(&dir).await;
        assert_eq!(v["kind"], "start");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "the sidecar stopped after the sink started"
        );
        task.abort();
    }
}
