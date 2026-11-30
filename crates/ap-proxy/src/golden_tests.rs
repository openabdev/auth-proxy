//! Golden files for the `best_effort` audit lines (design 3.4, acceptance criterion 1 of #32).
//!
//! The files under `testdata/audit-golden/` were produced by the code before the durable audit
//! work and pin the exact bytes of every line the default mode writes. A change to a golden file
//! is a change to `best_effort` output and has to be called out in review. Set
//! `AP_GOLDEN_UPDATE=1` to rewrite the files, which the test then reports as a failure so a
//! rewrite is never silent.
//!
//! The record-level cases here are compared byte for byte. The end-to-end flows in
//! `passthrough/golden_flow_tests.rs` normalize only the values that differ between runs: the hold
//! id, `duration_ms` and the port of the mock upstream.

use std::path::PathBuf;

use ap_core::audit::{AuditRec, HoldRec, HOLD_TRANSITIONS};

use crate::audit_sink::AuditSink;
use crate::test_support::buffer_sink;

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join("audit-golden")
        .join(name)
}

/// Compare `actual` with the golden file `name`, byte for byte.
pub(crate) fn assert_golden(name: &str, actual: &str) {
    let path = golden_path(name);
    if std::env::var_os("AP_GOLDEN_UPDATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        panic!("golden file {name} rewritten; unset AP_GOLDEN_UPDATE and review the diff");
    }
    let want = std::fs::read(&path).unwrap_or_else(|e| panic!("golden file {name}: {e}"));
    assert_eq!(
        String::from_utf8_lossy(&want),
        actual,
        "best_effort audit bytes changed ({name})"
    );
    assert_eq!(want, actual.as_bytes());
}

/// Replace the values that differ between runs. Everything else is left as written.
pub(crate) fn normalize(text: &str) -> String {
    text.lines()
        .map(|l| {
            let l = replace_value(l, "\"request_id\":\"", '"', "<id>");
            format!(
                "{}\n",
                mask_port(&mask_digits(&l, "\"duration_ms\":", "<ms>"))
            )
        })
        .collect()
}

/// Replace the text after `key` up to the next `end` character.
fn replace_value(line: &str, key: &str, end: char, with: &str) -> String {
    match line.find(key) {
        Some(i) => {
            let start = i + key.len();
            match line[start..].find(end) {
                Some(j) if &line[start..start + j] != with => {
                    format!("{}{}{}", &line[..start], with, &line[start + j..])
                }
                _ => line.to_string(),
            }
        }
        None => line.to_string(),
    }
}

/// Replace the run of digits after `key`.
fn mask_digits(line: &str, key: &str, with: &str) -> String {
    let Some(i) = line.find(key) else {
        return line.to_string();
    };
    let start = i + key.len();
    let n = line[start..].bytes().take_while(u8::is_ascii_digit).count();
    format!("{}{}{}", &line[..start], with, &line[start + n..])
}

/// `"upstream":"https://host:PORT"`: the mock upstream binds an ephemeral port.
fn mask_port(line: &str) -> String {
    let key = "\"upstream\":\"";
    let Some(i) = line.find(key) else {
        return line.to_string();
    };
    let start = i + key.len();
    let Some(j) = line[start..].find('"') else {
        return line.to_string();
    };
    let value = &line[start..start + j];
    match value.rfind(':') {
        Some(c) if value[c + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            format!(
                "{}{}:<port>{}",
                &line[..start],
                &value[..c],
                &line[start + j..]
            )
        }
        _ => line.to_string(),
    }
}

fn text_of(buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> String {
    String::from_utf8(buf.lock().unwrap().clone()).unwrap()
}

fn audit_rec(decision: &'static str, code: Option<&str>, status: u16) -> AuditRec {
    AuditRec {
        identity: "pty-team-a".into(),
        session: Some("s1".into()),
        generation: Some(3),
        route: Some("kiro-krs".into()),
        method: "POST".into(),
        path: "/v1/messages?stream=1#frag".into(),
        aws_target: Some("Svc.Op".into()),
        decision,
        code: code.map(str::to_string),
        status,
        duration_ms: 12,
        bytes_sent: None,
    }
}

#[test]
fn sidecar_allow_deny_and_upstream_reset_lines() {
    let (sink, buf) = buffer_sink();
    sink.write_rec(&audit_rec("allow", None, 200));
    sink.write_rec(&audit_rec("deny", Some("policy_denied"), 403));
    let mut reset = audit_rec("allow", Some("upstream_reset"), 200);
    reset.bytes_sent = Some(8);
    sink.write_rec(&reset);
    let mut no_session = audit_rec("deny", Some("unauthenticated"), 401);
    no_session.session = None;
    no_session.generation = None;
    no_session.route = None;
    no_session.aws_target = None;
    sink.write_rec(&no_session);
    assert_golden("sidecar.jsonl", &text_of(&buf));
}

#[test]
fn passthrough_deny_line() {
    let (sink, buf) = buffer_sink();
    let mut deny = audit_rec("deny", Some("policy_denied"), 403);
    deny.session = None;
    deny.generation = None;
    deny.aws_target = None;
    deny.route = Some("discord".into());
    deny.identity = "muse-pilot".into();
    deny.path = "/hold/ok?x=1".into();
    sink.write_rec(&deny);
    assert_golden("passthrough-deny.jsonl", &text_of(&buf));
}

fn hold_rec(transition: &'static str) -> HoldRec {
    HoldRec {
        request_id: "0123abcd0123abcd0123abcd0123abcd".into(),
        identity: "muse-pilot".into(),
        route: Some("discord".into()),
        method: "POST".into(),
        path: "/webhooks/123/SECRETTOKEN/messages?wait=true#f".into(),
        digest: Some("ab".repeat(32)),
        transition,
        approver: None,
        code: None,
        status: None,
        duration_ms: 3,
        auth_present: true,
        upstream: None,
        policy_generation: None,
    }
}

#[test]
fn every_hold_transition_line() {
    let (sink, buf) = buffer_sink();
    for t in HOLD_TRANSITIONS {
        let mut r = hold_rec(t);
        match *t {
            "held" => {
                r.upstream = Some("https://discord.example.test:443".into());
                r.policy_generation = Some(1);
            }
            "approved" | "denied" => r.approver = Some("alice".into()),
            "completed" => r.status = Some(200),
            "connect_failed" | "audit_unavailable" | "notify_failed" => {
                r.code = Some((*t).into());
            }
            _ => {}
        }
        sink.write_hold(&r);
    }
    assert_golden("hold-transitions.jsonl", &text_of(&buf));
}

#[test]
fn hold_record_without_optional_fields() {
    let (sink, buf) = buffer_sink();
    let mut r = hold_rec("held");
    r.digest = None;
    r.route = None;
    r.auth_present = false;
    r.path = "/hold/ok".into();
    sink.write_hold(&r);
    assert_golden("hold-minimal.jsonl", &text_of(&buf));
}

/// A raw line passes through unchanged and gets one newline.
#[test]
fn a_raw_line_gets_one_newline() {
    let (sink, buf) = buffer_sink();
    sink.write_line("{\"a\":1}");
    sink.write_line("{\"b\":2}\n");
    assert_eq!(text_of(&buf), "{\"a\":1}\n{\"b\":2}\n");
    let _ = AuditSink::stdout;
}

#[test]
fn normalize_masks_only_the_run_specific_values() {
    let line = "{\"request_id\":\"abc123\",\"x\":1,\"upstream\":\"https://h.test:4433\",\"duration_ms\":17,\"y\":2}\n";
    assert_eq!(
        normalize(line),
        "{\"request_id\":\"<id>\",\"x\":1,\"upstream\":\"https://h.test:<port>\",\"duration_ms\":<ms>,\"y\":2}\n"
    );
    let last = "{\"a\":1,\"duration_ms\":5}\n";
    assert_eq!(normalize(last), "{\"a\":1,\"duration_ms\":<ms>}\n");
}
