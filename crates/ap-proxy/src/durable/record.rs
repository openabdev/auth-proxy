//! Record kinds, the envelope and the size cap (design 3.3, 4A item 1, 5.1, 6.1).
//!
//! A record is built from a fixed struct per kind. The requester builds the body (the members
//! after the envelope) and the writer adds the envelope when it takes the record, because only the
//! writer knows the sequence number (4.2). In `fail_closed` the hold transition is the `kind`, the
//! digest is its 12-hex prefix (11 item 17), and the line carries `v, boot, seq, ts_ms, mono_ms,
//! kind, request_id, pipeline`. `best_effort` lines do not go through this module.

use std::fmt::Write as _;

use ap_core::audit::{path_only, AuditRec, HoldRec};
use ap_core::canon::redact_path;
use serde::Serialize;

/// Schema version of the file records.
pub const SCHEMA_VERSION: u32 = 1;
/// `path` is cut to this many bytes, marker included (4A item 1).
pub const MAX_PATH_BYTES: usize = 256;
/// `aws_target` is cut to this many bytes, marker included.
pub const MAX_AWS_TARGET_BYTES: usize = 128;
/// The digest keeps this many hex characters (11 item 17).
pub const DIGEST_PREFIX_HEX: usize = 12;
/// Upper bound of the envelope, braces, comma and newline included, for the largest values.
pub const ENVELOPE_MAX: usize = 160;
const TRUNC_MARKER: &str = "...";

/// The record kinds of design 3.3 that stage 1 writes to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Held,
    Approved,
    ForwardStarted,
    Denied,
    Expired,
    Abandoned,
    Superseded,
    DroppedOnReload,
    AbandonedAfterApprove,
    ConnectFailed,
    Completed,
    AuditUnavailable,
    NotifyFailed,
    ClaimAborted,
    Deny,
    DenyRateLimited,
    Decision,
    Start,
    Gap,
    SegmentStart,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Held => "held",
            Kind::Approved => "approved",
            Kind::ForwardStarted => "forward_started",
            Kind::Denied => "denied",
            Kind::Expired => "expired",
            Kind::Abandoned => "abandoned",
            Kind::Superseded => "superseded",
            Kind::DroppedOnReload => "dropped_on_reload",
            Kind::AbandonedAfterApprove => "abandoned_after_approve",
            Kind::ConnectFailed => "connect_failed",
            Kind::Completed => "completed",
            Kind::AuditUnavailable => "audit_unavailable",
            Kind::NotifyFailed => "notify_failed",
            Kind::ClaimAborted => "claim_aborted",
            Kind::Deny => "deny",
            Kind::DenyRateLimited => "deny_rate_limited",
            Kind::Decision => "decision",
            Kind::Start => "start",
            Kind::Gap => "gap",
            Kind::SegmentStart => "segment_start",
        }
    }

    /// The kind of a hold transition name (`HoldRec.transition`), or of `claim_aborted`.
    pub fn from_transition(t: &str) -> Option<Kind> {
        Some(match t {
            "held" => Kind::Held,
            "approved" => Kind::Approved,
            "forward_started" => Kind::ForwardStarted,
            "denied" => Kind::Denied,
            "expired" => Kind::Expired,
            "abandoned" => Kind::Abandoned,
            "superseded" => Kind::Superseded,
            "dropped_on_reload" => Kind::DroppedOnReload,
            "abandoned_after_approve" => Kind::AbandonedAfterApprove,
            "connect_failed" => Kind::ConnectFailed,
            "completed" => Kind::Completed,
            "audit_unavailable" => Kind::AuditUnavailable,
            "notify_failed" => Kind::NotifyFailed,
            "claim_aborted" => Kind::ClaimAborted,
            _ => return None,
        })
    }

    /// Write-ahead in `fail_closed` (3.3): the records that gate a held write.
    pub fn is_gating(self) -> bool {
        matches!(
            self,
            Kind::Held | Kind::Approved | Kind::ForwardStarted | Kind::Start | Kind::Gap
        )
    }
}

/// Which pipeline wrote the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pipeline {
    Sidecar,
    Passthrough,
}

impl Pipeline {
    fn as_str(self) -> &'static str {
        match self {
            Pipeline::Sidecar => "sidecar",
            Pipeline::Passthrough => "passthrough",
        }
    }
}

/// Why a record could not be built or queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The line would exceed `max_record_bytes` after truncation (4A item 1).
    TooLarge,
    /// The body did not serialize. Not expected: the bodies are plain structs.
    Serialize,
}

/// The values the writer adds when it takes a record.
pub struct Envelope<'a> {
    pub boot: &'a str,
    pub seq: u64,
    pub ts_ms: u64,
    pub mono_ms: u64,
}

/// A record without its envelope: the kind and the JSON members that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub kind: Kind,
    /// JSON object members, comma separated, without braces. Empty for a kind with no fields.
    body: String,
}

impl Record {
    fn from_body<B: Serialize>(kind: Kind, body: &B) -> Result<Record, RecordError> {
        let s = serde_json::to_string(body).map_err(|_| RecordError::Serialize)?;
        let inner = s
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .ok_or(RecordError::Serialize)?;
        Ok(Record {
            kind,
            body: inner.to_string(),
        })
    }

    /// The most bytes the finished line can take, newline included.
    pub fn max_line_len(&self) -> usize {
        ENVELOPE_MAX + self.body.len()
    }

    /// Refuse a record whose line could exceed `max_record_bytes`.
    pub fn check_size(&self, max_record_bytes: usize) -> Result<(), RecordError> {
        if self.max_line_len() > max_record_bytes {
            Err(RecordError::TooLarge)
        } else {
            Ok(())
        }
    }

    /// The finished line with its newline.
    pub fn line(&self, env: &Envelope<'_>) -> String {
        let mut s = String::with_capacity(self.body.len() + ENVELOPE_MAX);
        let _ = write!(
            s,
            "{{\"v\":{},\"boot\":\"{}\",\"seq\":{},\"ts_ms\":{},\"mono_ms\":{},\"kind\":\"{}\"",
            SCHEMA_VERSION,
            env.boot,
            env.seq,
            env.ts_ms,
            env.mono_ms,
            self.kind.as_str()
        );
        if !self.body.is_empty() {
            s.push(',');
            s.push_str(&self.body);
        }
        s.push_str("}\n");
        s
    }

    // ---- builders

    /// A hold transition of the passthrough pipeline.
    pub fn from_hold(rec: &HoldRec) -> Result<Record, RecordError> {
        let kind = Kind::from_transition(rec.transition).ok_or(RecordError::Serialize)?;
        let (path, trunc) = file_path(&rec.path);
        #[derive(Serialize)]
        struct Body<'a> {
            request_id: &'a str,
            pipeline: &'static str,
            identity: &'a str,
            route: Option<&'a str>,
            method: &'a str,
            path: String,
            digest: Option<&'a str>,
            approver: Option<&'a str>,
            code: Option<&'a str>,
            status: Option<u16>,
            duration_ms: u64,
            auth_present: bool,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            trunc: bool,
        }
        Record::from_body(
            kind,
            &Body {
                request_id: &rec.request_id,
                pipeline: Pipeline::Passthrough.as_str(),
                identity: &rec.identity,
                route: rec.route.as_deref(),
                method: &rec.method,
                path,
                digest: rec.digest.as_deref().map(digest_prefix),
                approver: rec.approver.as_deref(),
                code: rec.code.as_deref(),
                status: rec.status,
                duration_ms: rec.duration_ms,
                auth_present: rec.auth_present,
                trunc,
            },
        )
    }

    /// A durable `decision` (allow) record written before the credential swap and before the
    /// request is handed to the upstream client (stage 3).
    #[allow(clippy::too_many_arguments)]
    pub fn decision(
        request_id: &str,
        pipeline: Pipeline,
        identity: &str,
        session: Option<&str>,
        generation: Option<u64>,
        route: &str,
        method: &str,
        raw_path: &str,
        aws_target: Option<&str>,
    ) -> Result<Record, RecordError> {
        let (path, path_cut) = file_path(raw_path);
        let (aws, aws_cut) = match aws_target {
            Some(t) => {
                let (t, cut) = truncate_marked(t, MAX_AWS_TARGET_BYTES);
                (Some(t), cut)
            }
            None => (None, false),
        };
        let norm_method = match method {
            "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
            | "PATCH" => method,
            _ => "other",
        };
        #[derive(Serialize)]
        struct Body<'a> {
            request_id: &'a str,
            pipeline: &'static str,
            identity: &'a str,
            session: Option<&'a str>,
            generation: Option<u64>,
            route: &'a str,
            method: &'a str,
            path: &'a str,
            aws_target: Option<&'a str>,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            trunc: bool,
        }
        Self::from_body(
            Kind::Decision,
            &Body {
                request_id,
                pipeline: pipeline.as_str(),
                identity,
                session,
                generation,
                route,
                method: norm_method,
                path: &path,
                aws_target: aws.as_deref(),
                trunc: path_cut || aws_cut,
            },
        )
    }

    /// A refusal line of a held route. `request_id` is null: a refusal before admission has no
    /// hold id in stage 1 (5.2).
    pub fn from_deny(rec: &AuditRec, pipeline: Pipeline) -> Result<Record, RecordError> {
        let (path, path_cut) = file_path(&rec.path);
        let (aws, aws_cut) = match rec.aws_target.as_deref() {
            Some(t) => {
                let (t, cut) = truncate_marked(t, MAX_AWS_TARGET_BYTES);
                (Some(t), cut)
            }
            None => (None, false),
        };
        #[derive(Serialize)]
        struct Body<'a> {
            request_id: Option<&'a str>,
            pipeline: &'static str,
            identity: &'a str,
            session: Option<&'a str>,
            generation: Option<u64>,
            route: Option<&'a str>,
            method: &'a str,
            path: String,
            aws_target: Option<String>,
            decision: &'static str,
            code: Option<&'a str>,
            status: u16,
            duration_ms: u64,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            trunc: bool,
        }
        Record::from_body(
            Kind::Deny,
            &Body {
                request_id: None,
                pipeline: pipeline.as_str(),
                identity: &rec.identity,
                session: rec.session.as_deref(),
                generation: rec.generation,
                route: rec.route.as_deref(),
                method: &rec.method,
                path,
                aws_target: aws,
                decision: rec.decision,
                code: rec.code.as_deref(),
                status: rec.status,
                duration_ms: rec.duration_ms,
                trunc: path_cut || aws_cut,
            },
        )
    }

    /// The first record of a boot (3.3, 4.5).
    pub fn start(prev_tail: &str) -> Result<Record, RecordError> {
        #[derive(Serialize)]
        struct Body<'a> {
            mode: &'static str,
            fsync: &'static str,
            version: &'static str,
            prev_tail: &'a str,
        }
        Record::from_body(
            Kind::Start,
            &Body {
                mode: "fail_closed",
                fsync: "per_record",
                version: env!("CARGO_PKG_VERSION"),
                prev_tail,
            },
        )
    }

    /// The first record after a recovery from a failed durable write (4.4).
    pub fn gap(g: &GapInfo<'_>) -> Result<Record, RecordError> {
        #[derive(Serialize)]
        struct Body<'a> {
            reason: &'static str,
            errno: Option<i32>,
            last_durable_seq: u64,
            lost_from_seq: u64,
            lost_to_seq: u64,
            prev_segment: &'a str,
        }
        Record::from_body(
            Kind::Gap,
            &Body {
                reason: g.reason.as_str(),
                errno: g.errno,
                last_durable_seq: g.last_durable_seq,
                lost_from_seq: g.last_durable_seq + 1,
                lost_to_seq: g.lost_to_seq,
                prev_segment: g.prev_segment,
            },
        )
    }

    /// One per second at most, when the deny bucket dropped records (4A item 2).
    pub fn deny_rate_limited(count: u64) -> Result<Record, RecordError> {
        #[derive(Serialize)]
        struct Body {
            count: u64,
        }
        Record::from_body(Kind::DenyRateLimited, &Body { count })
    }
}

/// Why a durable write failed, as a fixed enum for the `gap` record (4.4, 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    Fsync,
    Write,
    Enospc,
    Timeout,
    Open,
}

impl GapReason {
    pub fn as_str(self) -> &'static str {
        match self {
            GapReason::Fsync => "fsync",
            GapReason::Write => "write",
            GapReason::Enospc => "enospc",
            GapReason::Timeout => "timeout",
            GapReason::Open => "open",
        }
    }
}

/// The numbers of a `gap` record (4.4).
pub struct GapInfo<'a> {
    pub reason: GapReason,
    pub errno: Option<i32>,
    /// `N`: the highest `seq` acknowledged durable in this boot. 0 when none.
    pub last_durable_seq: u64,
    /// `M`: the highest `seq` assigned before the failure.
    pub lost_to_seq: u64,
    pub prev_segment: &'a str,
}

fn digest_prefix(d: &str) -> &str {
    let n = d.len().min(DIGEST_PREFIX_HEX);
    // A digest is ASCII hex, but never slice inside a character if it is not.
    let mut end = n;
    while !d.is_char_boundary(end) {
        end -= 1;
    }
    &d[..end]
}

/// Route-relative, query and fragment dropped, token segments redacted, cut to 256 bytes.
fn file_path(raw: &str) -> (String, bool) {
    truncate_marked(&redact_path(&path_only(raw)), MAX_PATH_BYTES)
}

/// Cut `s` to at most `max` bytes at a character boundary, with a trailing marker counted in the
/// limit. Returns the text and whether it was cut.
pub fn truncate_marked(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max.saturating_sub(TRUNC_MARKER.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}{}", &s[..end], TRUNC_MARKER), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ap_core::audit::HOLD_TRANSITIONS;
    use serde_json::Value;

    fn env() -> Envelope<'static> {
        Envelope {
            boot: "00112233445566ff",
            seq: 7,
            ts_ms: 1_700_000_000_000,
            mono_ms: 42,
        }
    }

    fn hold(transition: &'static str) -> HoldRec {
        HoldRec {
            request_id: "0123abcd0123abcd0123abcd0123abcd".into(),
            identity: "muse-pilot".into(),
            route: Some("discord".into()),
            method: "POST".into(),
            path: "/hold/ok?x=1".into(),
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

    fn deny() -> AuditRec {
        AuditRec {
            identity: "muse-pilot".into(),
            session: None,
            generation: None,
            route: Some("discord".into()),
            method: "GET".into(),
            path: "/nowhere?q=1".into(),
            aws_target: None,
            decision: "deny",
            code: Some("no_grant".into()),
            status: 423,
            duration_ms: 1,
            bytes_sent: None,
        }
    }

    fn parse(r: &Record) -> Value {
        let line = r.line(&env());
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1, "one line per record");
        serde_json::from_str(line.trim_end()).expect("a record is one JSON object")
    }

    fn keys(v: &Value) -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    }

    fn sorted(names: &[&str]) -> Vec<String> {
        let mut k: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        k.sort();
        k
    }

    const ENVELOPE_KEYS: [&str; 6] = ["v", "boot", "seq", "ts_ms", "mono_ms", "kind"];

    fn with_envelope(extra: &[&str]) -> Vec<String> {
        let mut all: Vec<&str> = ENVELOPE_KEYS.to_vec();
        all.extend_from_slice(extra);
        sorted(&all)
    }

    #[test]
    fn every_hold_kind_has_exactly_the_allowed_key_set() {
        let want = with_envelope(&[
            "request_id",
            "pipeline",
            "identity",
            "route",
            "method",
            "path",
            "digest",
            "approver",
            "code",
            "status",
            "duration_ms",
            "auth_present",
        ]);
        let mut names: Vec<&str> = HOLD_TRANSITIONS.to_vec();
        names.push("claim_aborted");
        for t in names {
            let r = Record::from_hold(&hold(t)).unwrap();
            let v = parse(&r);
            assert_eq!(keys(&v), want, "kind {t}");
            assert_eq!(v["kind"], t);
            assert_eq!(v["v"], 1);
            assert_eq!(v["boot"], "00112233445566ff");
            assert_eq!(v["seq"], 7);
            assert_eq!(v["pipeline"], "passthrough");
            // The transition is the kind: there is no `transition` member.
            assert!(v.get("transition").is_none());
        }
    }

    #[test]
    fn deny_kind_key_set() {
        let v = parse(&Record::from_deny(&deny(), Pipeline::Passthrough).unwrap());
        assert_eq!(
            keys(&v),
            with_envelope(&[
                "request_id",
                "pipeline",
                "identity",
                "session",
                "generation",
                "route",
                "method",
                "path",
                "aws_target",
                "decision",
                "code",
                "status",
                "duration_ms",
            ])
        );
        assert_eq!(v["kind"], "deny");
        assert!(v["request_id"].is_null());
        assert_eq!(v["path"], "/nowhere");
    }

    #[test]
    fn writer_made_kinds_key_sets() {
        let v = parse(&Record::start("none").unwrap());
        assert_eq!(
            keys(&v),
            with_envelope(&["mode", "fsync", "version", "prev_tail"])
        );
        assert_eq!(v["mode"], "fail_closed");
        assert_eq!(v["fsync"], "per_record");
        assert_eq!(v["prev_tail"], "none");

        let g = GapInfo {
            reason: GapReason::Enospc,
            errno: Some(28),
            last_durable_seq: 4,
            lost_to_seq: 9,
            prev_segment: "audit.00112233445566ff.00000000000000000001.jsonl",
        };
        let v = parse(&Record::gap(&g).unwrap());
        assert_eq!(
            keys(&v),
            with_envelope(&[
                "reason",
                "errno",
                "last_durable_seq",
                "lost_from_seq",
                "lost_to_seq",
                "prev_segment"
            ])
        );
        assert_eq!(v["reason"], "enospc");
        assert_eq!(v["lost_from_seq"], 5);
        assert_eq!(v["lost_to_seq"], 9);

        let v = parse(&Record::deny_rate_limited(17).unwrap());
        assert_eq!(keys(&v), with_envelope(&["count"]));
        assert_eq!(v["count"], 17);
    }

    #[test]
    fn the_digest_is_a_12_hex_prefix_and_the_path_is_redacted() {
        let mut h = hold("held");
        h.path = "/webhooks/123/SECRETTOKEN/messages?wait=true#f".into();
        let v = parse(&Record::from_hold(&h).unwrap());
        assert_eq!(v["digest"], "abababababab");
        assert_eq!(v["path"], "/webhooks/123/<redacted>/messages");
        let line = Record::from_hold(&h).unwrap().line(&env());
        assert!(!line.contains("SECRETTOKEN") && !line.contains("wait=true"));
        // No digest stays null.
        h.digest = None;
        assert!(parse(&Record::from_hold(&h).unwrap())["digest"].is_null());
    }

    #[test]
    fn an_oversized_path_is_cut_with_a_marker_and_trunc() {
        let mut h = hold("held");
        h.path = format!("/hold/{}", "a".repeat(5000));
        let r = Record::from_hold(&h).unwrap();
        let v = parse(&r);
        let p = v["path"].as_str().unwrap();
        assert_eq!(p.len(), MAX_PATH_BYTES);
        assert!(p.ends_with("..."));
        assert_eq!(v["trunc"], true);
        assert!(r.line(&env()).len() <= 4096);
        r.check_size(4096).unwrap();
        // A path that fits carries no `trunc` member.
        h.path = "/hold/ok".into();
        assert!(parse(&Record::from_hold(&h).unwrap())
            .get("trunc")
            .is_none());
    }

    #[test]
    fn an_oversized_aws_target_is_cut_with_a_marker_and_trunc() {
        let mut d = deny();
        d.aws_target = Some(format!("Svc.{}", "Z".repeat(10_000)));
        let r = Record::from_deny(&d, Pipeline::Sidecar).unwrap();
        let v = parse(&r);
        let t = v["aws_target"].as_str().unwrap();
        assert_eq!(t.len(), MAX_AWS_TARGET_BYTES);
        assert!(t.ends_with("..."));
        assert_eq!(v["trunc"], true);
        assert_eq!(v["pipeline"], "sidecar");
        r.check_size(4096).unwrap();
    }

    #[test]
    fn truncation_never_splits_a_character() {
        let s = "é".repeat(400);
        let (t, cut) = truncate_marked(&s, 256);
        assert!(cut);
        assert!(t.len() <= 256);
        assert!(t.ends_with("..."));
        assert!(std::str::from_utf8(t.as_bytes()).is_ok());
        let (same, cut) = truncate_marked("short", 256);
        assert_eq!((same.as_str(), cut), ("short", false));
        let (exact, cut) = truncate_marked(&"x".repeat(256), 256);
        assert_eq!((exact.len(), cut), (256, false));
    }

    #[test]
    fn control_characters_stay_inside_the_line() {
        let mut h = hold("held");
        h.identity = "a\nb\"c\\d\u{0007}".into();
        h.path = "/hold/a\nb".into();
        let r = Record::from_hold(&h).unwrap();
        let v = parse(&r);
        assert_eq!(v["identity"], "a\nb\"c\\d\u{7}");
    }

    #[test]
    fn a_line_over_the_cap_is_refused_by_the_size_check() {
        let mut h = hold("held");
        h.identity = "x".repeat(5000);
        let r = Record::from_hold(&h).unwrap();
        assert_eq!(r.check_size(4096), Err(RecordError::TooLarge));
        assert_eq!(r.check_size(1 << 20), Ok(()));
    }

    #[test]
    fn decision_record_schema_trunc_and_method_normalization() {
        for std_m in [
            "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
        ] {
            let r = Record::decision(
                "0123456789abcdef0123456789abcdef",
                Pipeline::Sidecar,
                "pty-team-a",
                Some("sess-1"),
                Some(2),
                "kiro-krs",
                std_m,
                "/v1/test",
                None,
            )
            .unwrap();
            let v: serde_json::Value = serde_json::from_str(&format!("{{{}}}", r.body)).unwrap();
            assert_eq!(v["method"], std_m, "method {std_m} must be preserved");
        }
        for unknown_m in ["MKCOL", "FOOBAR"] {
            let r = Record::decision(
                "0123456789abcdef0123456789abcdef",
                Pipeline::Sidecar,
                "pty-team-a",
                Some("sess-1"),
                Some(2),
                "kiro-krs",
                unknown_m,
                &format!("/{}", "a".repeat(2000)),
                Some("AmazonCodeWhispererStreamingService.GenerateAssistantResponse"),
            )
            .unwrap();
            assert_eq!(r.kind, Kind::Decision);
            let v: serde_json::Value = serde_json::from_str(&format!("{{{}}}", r.body)).unwrap();
            assert_eq!(v["method"], "other");
            assert_eq!(v["pipeline"], "sidecar");
            assert_eq!(v["trunc"], true);
            assert_eq!(
                v["aws_target"],
                "AmazonCodeWhispererStreamingService.GenerateAssistantResponse"
            );
        }
    }

    #[test]
    fn the_envelope_bound_holds_for_the_largest_values() {
        let e = Envelope {
            boot: "ffffffffffffffff",
            seq: u64::MAX,
            ts_ms: u64::MAX,
            mono_ms: u64::MAX,
        };
        let r = Record {
            kind: Kind::AbandonedAfterApprove,
            body: "\"a\":1".into(),
        };
        let line = r.line(&e);
        assert!(
            line.len() <= r.max_line_len(),
            "{} > {}",
            line.len(),
            r.max_line_len()
        );
    }

    #[test]
    fn gating_kinds() {
        for k in [Kind::Held, Kind::Approved, Kind::ForwardStarted] {
            assert!(k.is_gating());
        }
        for k in [
            Kind::Denied,
            Kind::Expired,
            Kind::Completed,
            Kind::ConnectFailed,
            Kind::Deny,
            Kind::ClaimAborted,
            Kind::AuditUnavailable,
        ] {
            assert!(!k.is_gating());
        }
        assert!(Kind::from_transition("bogus").is_none());
    }
}
