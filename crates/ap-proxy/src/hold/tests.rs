//! Deterministic tests for the hold table. Time is paused, so the 2 s confirm window and the
//! cooldown run on the virtual clock.

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::oneshot::error::TryRecvError;

use super::*;

const SECRET_AUTH: &str = "Bot SENTINEL-AUTH-VALUE";
const SECRET_BODY: &str = "SENTINEL-BODY-TEXT";
const SECRET_KEY: &str = "SENTINEL-API-KEY";

fn limits(total: usize, per: usize, cooldown_secs: u64) -> Limits {
    Limits {
        hold: Duration::from_secs(120),
        max_total: total,
        max_per_identity: per,
        cooldown: Duration::from_secs(cooldown_secs),
    }
}

fn table(total: usize, per: usize, cooldown_secs: u64) -> Arc<Table> {
    Arc::new(Table::new(limits(total, per, cooldown_secs)))
}

fn req(auth: &str, body: &str) -> Arc<HeldRequest> {
    Arc::new(HeldRequest {
        method: "POST".into(),
        route: "discord".into(),
        upstream: Upstream {
            scheme: "https".into(),
            host: "discord.example.test".into(),
            port: 443,
            keep_auth: Vec::new(),
        },
        generation: 1,
        path: "/channels/1/messages".into(),
        query: Some("wait=true".into()),
        headers: vec![
            ("authorization".into(), auth.as_bytes().to_vec()),
            ("content-type".into(), b"application/json".to_vec()),
            ("x-api-key".into(), SECRET_KEY.as_bytes().to_vec()),
        ],
        body: Bytes::copy_from_slice(body.as_bytes()),
        token_admitted: false,
    })
}

fn ok(_: &str, _: &str) -> io::Result<()> {
    Ok(())
}

fn admit(t: &Table, identity: &str, r: Arc<HeldRequest>) -> Admission {
    t.admit(identity, r, ok)
}

fn held(t: &Table, identity: &str, r: Arc<HeldRequest>) -> Held {
    match admit(t, identity, r) {
        Admission::Held(h) => h,
        Admission::Refused(c) => panic!("refused: {}", c.code_str()),
    }
}

fn refused(a: Admission) -> Code {
    match a {
        Admission::Refused(c) => c,
        Admission::Held(h) => panic!("held {}", h.id),
    }
}

/// How a simulated handler answers an approve.
#[derive(Clone, Copy)]
enum Mode {
    Send(Confirm),
    DropIt,
    /// Keep the confirm sender alive and never answer.
    Hold,
}

/// Run a handler for `h` that answers an approve as `mode`. The task returns the decision label.
fn handler(h: Held, mode: Mode) -> tokio::task::JoinHandle<&'static str> {
    tokio::spawn(async move {
        match h.decision.await {
            Ok(Decision::Approved { confirm, .. }) => {
                match mode {
                    Mode::Send(c) => confirm.send(c),
                    Mode::DropIt => drop(confirm),
                    Mode::Hold => std::future::pending::<()>().await,
                }
                "approved"
            }
            Ok(Decision::Denied { .. }) => "denied",
            Ok(Decision::Superseded { .. }) => "superseded",
            Ok(Decision::Dropped) => "dropped",
            Ok(Decision::Shutdown) => "shutdown",
            Err(_) => "no_decision",
        }
    })
}

// ---- state machine -------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn approve_success_then_already_decided() {
    let t = table(8, 4, 60);
    let h = held(&t, "muse", req(SECRET_AUTH, "a"));
    let id = h.id.clone();
    let task = handler(h, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&id, "alice").await, ApproveResult::Success);
    assert_eq!(task.await.unwrap(), "approved");
    assert_eq!(t.state(&id), Some(State::Approved));
    assert_eq!(t.approve(&id, "alice").await, ApproveResult::AlreadyDecided);
    assert_eq!(t.deny(&id, "alice"), DenyResult::AlreadyDecided);
    assert!(!t.expire(&id));
    assert!(!t.abandon(&id));
    assert_eq!(t.pending_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn approve_result_rows() {
    // Approved, handler answers Abandoned before milestone 2.
    let t = table(8, 4, 0);
    let h = held(&t, "muse", req(SECRET_AUTH, "1"));
    let id = h.id.clone();
    let _task = handler(h, Mode::Send(Confirm::Abandoned));
    assert_eq!(
        t.approve(&id, "a").await,
        ApproveResult::ApprovedButAbandoned
    );

    // Approved, handler drops the confirm sender.
    let h = held(&t, "muse", req(SECRET_AUTH, "2"));
    let id = h.id.clone();
    let _task = handler(h, Mode::DropIt);
    assert_eq!(
        t.approve(&id, "a").await,
        ApproveResult::ApprovedButAbandoned
    );

    // Approved, handler future already gone (decision receiver dropped).
    let h = held(&t, "muse", req(SECRET_AUTH, "3"));
    let id = h.id.clone();
    drop(h.decision);
    assert_eq!(
        t.approve(&id, "a").await,
        ApproveResult::ApprovedButAbandoned
    );
    assert!(!t.abandon(&id), "the approve already won");
    assert_eq!(t.state(&id), Some(State::Approved));

    // Approved, no confirmation within 2 s.
    let h = held(&t, "muse", req(SECRET_AUTH, "4"));
    let id = h.id.clone();
    let _task = handler(h, Mode::Hold);
    let before = tokio::time::Instant::now();
    assert_eq!(
        t.approve(&id, "a").await,
        ApproveResult::ApprovedUnconfirmed
    );
    assert_eq!(before.elapsed(), CONFIRM_TIMEOUT);

    // Approved, audit write failed / connect failed.
    let h = held(&t, "muse", req(SECRET_AUTH, "5"));
    let id = h.id.clone();
    let _task = handler(h, Mode::Send(Confirm::AuditUnavailable));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::AuditUnavailable);
    let h = held(&t, "muse", req(SECRET_AUTH, "6"));
    let id = h.id.clone();
    let _task = handler(h, Mode::Send(Confirm::ConnectFailed));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::ConnectFailed);
}

#[tokio::test(start_paused = true)]
async fn approve_rows_for_decided_states() {
    let t = table(8, 4, 0);

    let h = held(&t, "muse", req(SECRET_AUTH, "denied"));
    let id = h.id.clone();
    assert_eq!(t.deny(&id, "bob"), DenyResult::Denied);
    assert_eq!(t.approve(&id, "a").await, ApproveResult::AlreadyDecided);
    assert_eq!(t.deny(&id, "bob"), DenyResult::AlreadyDecided);

    let h = held(&t, "muse", req(SECRET_AUTH, "expired"));
    let id = h.id.clone();
    assert!(t.expire(&id));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Expired);
    assert_eq!(t.deny(&id, "a"), DenyResult::Expired);
    assert!(!t.expire(&id), "a second expire does nothing");

    let h = held(&t, "muse", req(SECRET_AUTH, "abandoned"));
    let id = h.id.clone();
    assert!(t.abandon(&id));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Gone);
    assert_eq!(t.deny(&id, "a"), DenyResult::Gone);

    let h = held(&t, "other", req(SECRET_AUTH, "dropped"));
    let id = h.id.clone();
    assert_eq!(t.drop_identities_missing(&HashSet::new()), 1);
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Dropped);
    assert_eq!(t.deny(&id, "a"), DenyResult::Dropped);

    assert_eq!(t.approve("no-such-id", "a").await, ApproveResult::NotFound);
    assert_eq!(t.deny("no-such-id", "a"), DenyResult::NotFound);
    drop(h.decision);
}

#[tokio::test(start_paused = true)]
async fn approve_on_superseded_names_the_newest_entry() {
    let t = table(8, 4, 60);
    let first = held(&t, "muse", req(SECRET_AUTH, "same"));
    let first_id = first.id.clone();
    let second = held(&t, "muse", req(SECRET_AUTH, "same"));
    assert_eq!(second.superseded.as_deref(), Some(first_id.as_str()));
    assert_eq!(
        t.approve(&first_id, "a").await,
        ApproveResult::Superseded {
            newest: second.id.clone()
        }
    );
    assert_eq!(
        t.deny(&first_id, "a"),
        DenyResult::Superseded {
            newest: second.id.clone()
        }
    );
    assert_eq!(t.state(&first_id), Some(State::Superseded));
    assert_eq!(t.state(&second.id), Some(State::Pending));
}

#[tokio::test(start_paused = true)]
async fn each_transition_order_has_one_winner() {
    #[derive(Clone, Copy)]
    enum Act {
        Approve,
        Deny,
        Expire,
    }
    use Act::*;
    let orders = [
        [Approve, Deny, Expire],
        [Approve, Expire, Deny],
        [Deny, Approve, Expire],
        [Deny, Expire, Approve],
        [Expire, Approve, Deny],
        [Expire, Deny, Approve],
    ];
    for order in orders {
        let t = table(8, 4, 0);
        let h = held(&t, "muse", req(SECRET_AUTH, "race"));
        let id = h.id.clone();
        let _handler = handler(h, Mode::Send(Confirm::Started));
        let mut tasks = Vec::new();
        for act in order {
            let t = t.clone();
            let id = id.clone();
            tasks.push(tokio::spawn(async move {
                match act {
                    Approve => t.approve(&id, "a").await == ApproveResult::Success,
                    Deny => t.deny(&id, "a") == DenyResult::Denied,
                    Expire => t.expire(&id),
                }
            }));
        }
        let mut wins = 0;
        for task in tasks {
            if task.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "exactly one of approve, deny and expire wins");
        assert_eq!(t.pending_len(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn two_concurrent_approves_one_success_one_already_decided() {
    let t = table(8, 4, 60);
    let h = held(&t, "muse", req(SECRET_AUTH, "x"));
    let id = h.id.clone();
    let _handler = handler(h, Mode::Send(Confirm::Started));
    let a = {
        let (t, id) = (t.clone(), id.clone());
        tokio::spawn(async move { t.approve(&id, "a").await })
    };
    let b = {
        let (t, id) = (t.clone(), id.clone());
        tokio::spawn(async move { t.approve(&id, "b").await })
    };
    let mut got = vec![a.await.unwrap(), b.await.unwrap()];
    got.sort_by_key(|r| r.as_str());
    assert_eq!(
        got,
        vec![ApproveResult::AlreadyDecided, ApproveResult::Success]
    );
}

#[tokio::test(start_paused = true)]
async fn expire_and_abandon_send_no_decision_but_free_the_slot() {
    let t = table(8, 1, 0);
    let mut h = held(&t, "muse", req(SECRET_AUTH, "e"));
    assert!(t.expire(&h.id));
    assert!(matches!(h.decision.try_recv(), Err(TryRecvError::Closed)));
    let mut h2 = held(&t, "muse", req(SECRET_AUTH, "f"));
    assert!(t.abandon(&h2.id));
    assert!(matches!(h2.decision.try_recv(), Err(TryRecvError::Closed)));
    assert_eq!(t.pending_len(), 0);
}

// ---- admission -----------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ten_rapid_retries_leave_one_entry() {
    let t = table(8, 4, 60);
    let mut all: Vec<Held> = Vec::new();
    for _ in 0..10 {
        all.push(held(&t, "muse", req(SECRET_AUTH, "same")));
    }
    assert_eq!(t.pending_len(), 1);
    assert!(all[0].superseded.is_none(), "only the first one notifies");
    for i in 1..10 {
        assert_eq!(all[i].superseded.as_deref(), Some(all[i - 1].id.as_str()));
    }
    let ids: Vec<String> = all.iter().map(|h| h.id.clone()).collect();
    for (i, h) in all.iter_mut().enumerate().take(9) {
        match h.decision.try_recv() {
            Ok(Decision::Superseded { newest }) => assert_eq!(newest, ids[i + 1], "entry {i}"),
            other => panic!("entry {i}: {other:?}"),
        }
    }
    assert!(matches!(
        all[9].decision.try_recv(),
        Err(TryRecvError::Empty)
    ));
    // Every older id resolves to the newest entry, not just to its direct replacement.
    for old in &ids[..9] {
        assert_eq!(
            t.approve(old, "a").await,
            ApproveResult::Superseded {
                newest: ids[9].clone()
            }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn changed_authorization_is_a_distinct_entry() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req("Bot ONE", "same"));
    let b = held(&t, "muse", req("Bot TWO", "same"));
    assert!(b.superseded.is_none());
    assert_ne!(a.id, b.id);
    assert_eq!(t.pending_len(), 2);
    assert_eq!(t.state(&a.id), Some(State::Pending));
    // The audit digest is credential-blind, so it is the same for both.
    assert_eq!(a.digest, b.digest);
}

#[tokio::test(start_paused = true)]
async fn same_body_for_another_identity_is_not_a_duplicate() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "same"));
    let b = held(&t, "other", req(SECRET_AUTH, "same"));
    assert!(b.superseded.is_none());
    assert_eq!(t.state(&a.id), Some(State::Pending));
    assert_eq!(t.pending_len(), 2);
}

#[tokio::test(start_paused = true)]
async fn caps_per_identity_then_total() {
    let t = table(3, 2, 60);
    let _a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let _b = held(&t, "muse", req(SECRET_AUTH, "2"));
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "3"))),
        Code::IdentityCap
    );
    let _c = held(&t, "other", req(SECRET_AUTH, "4"));
    assert_eq!(
        refused(admit(&t, "other", req(SECRET_AUTH, "5"))),
        Code::TableFull
    );
    // An identity at both caps reports the per-identity cap first.
    let t = table(2, 2, 60);
    let _a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let _b = held(&t, "muse", req(SECRET_AUTH, "2"));
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "3"))),
        Code::IdentityCap
    );
    assert_eq!(t.pending_len(), 2);
}

#[tokio::test(start_paused = true)]
async fn identical_retry_at_a_cap_supersedes() {
    let t = table(2, 2, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let _b = held(&t, "muse", req(SECRET_AUTH, "2"));
    // Per-identity and total caps are both full; the identical retry is not counted.
    let again = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(again.superseded.as_deref(), Some(a.id.as_str()));
    assert_eq!(t.pending_len(), 2);
    assert_eq!(t.state(&a.id), Some(State::Superseded));
}

#[tokio::test(start_paused = true)]
async fn deny_and_expire_free_the_slot_at_once() {
    let t = table(8, 1, 0);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "2"))),
        Code::IdentityCap
    );
    assert_eq!(t.deny(&a.id, "bob"), DenyResult::Denied);
    let b = held(&t, "muse", req(SECRET_AUTH, "2"));
    assert!(t.expire(&b.id));
    let _c = held(&t, "muse", req(SECRET_AUTH, "3"));
}

#[tokio::test(start_paused = true)]
async fn approved_entry_no_longer_counts_against_the_caps() {
    let t = table(8, 1, 0);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let id = a.id.clone();
    let _handler = handler(a, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Success);
    let _b = held(&t, "muse", req(SECRET_AUTH, "2"));
}

// ---- cooldown ------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn deny_starts_a_cooldown_that_ends() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.deny(&a.id, "bob"), DenyResult::Denied);
    assert_eq!(t.pending_len(), 0, "the slot is free at once");
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "1"))),
        Code::Cooldown
    );
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "other body"))),
        Code::Cooldown
    );
    let _elsewhere = held(&t, "other", req(SECRET_AUTH, "1"));
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "1"))),
        Code::Cooldown
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    let _again = held(&t, "muse", req(SECRET_AUTH, "1"));
}

#[tokio::test(start_paused = true)]
async fn expiry_starts_a_cooldown() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert!(t.expire(&a.id));
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "2"))),
        Code::Cooldown
    );
}

#[tokio::test(start_paused = true)]
async fn cooldown_zero_disables_it() {
    let t = table(8, 4, 0);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.deny(&a.id, "bob"), DenyResult::Denied);
    let _b = held(&t, "muse", req(SECRET_AUTH, "1"));
}

#[tokio::test(start_paused = true)]
async fn only_deny_and_expiry_start_a_cooldown() {
    let t = table(8, 4, 60);

    let a = held(&t, "muse", req(SECRET_AUTH, "abandon"));
    assert!(t.abandon(&a.id));
    let b = held(&t, "muse", req(SECRET_AUTH, "approve"));
    let b_id = b.id.clone();
    let _h = handler(b, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&b_id, "a").await, ApproveResult::Success);
    let _c = held(&t, "muse", req(SECRET_AUTH, "supersede"));
    let _d = held(&t, "muse", req(SECRET_AUTH, "supersede"));
    assert_eq!(t.drop_all(), 1);
    let _e = held(&t, "muse", req(SECRET_AUTH, "after reload drop"));

    // A failed audit write is not the identity's doing.
    let t2 = table(8, 4, 60);
    let failing = t2.admit("muse", req(SECRET_AUTH, "x"), |_, _| {
        Err(io::Error::other("disk"))
    });
    assert_eq!(refused(failing), Code::AuditUnavailable);
    let _ok = held(&t2, "muse", req(SECRET_AUTH, "x"));
}

#[tokio::test(start_paused = true)]
async fn cooldown_beats_duplicate_and_leaves_pending_entries() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "keeps waiting"));
    let b = held(&t, "muse", req(SECRET_AUTH, "gets denied"));
    assert_eq!(t.deny(&b.id, "bob"), DenyResult::Denied);

    // An identical retry of the still-pending `a` hits the cooldown first; it does not supersede.
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "keeps waiting"))),
        Code::Cooldown
    );
    assert_eq!(t.state(&a.id), Some(State::Pending));
    let a_id = a.id.clone();
    let _h = handler(a, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&a_id, "alice").await, ApproveResult::Success);
}

// ---- audit-before-insert -------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn failed_persist_changes_nothing() {
    let t = table(8, 4, 60);
    let mut old = held(&t, "muse", req(SECRET_AUTH, "same"));
    let r = t.admit("muse", req(SECRET_AUTH, "same"), |_, _| {
        Err(io::Error::other("sink down"))
    });
    assert_eq!(refused(r), Code::AuditUnavailable);
    assert_eq!(t.pending_len(), 1);
    assert_eq!(t.state(&old.id), Some(State::Pending), "no supersede");
    assert!(matches!(old.decision.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test(start_paused = true)]
async fn persist_sees_the_id_and_digest_of_the_new_entry() {
    let t = table(8, 4, 60);
    let mut seen = None;
    let r = t.admit("muse", req(SECRET_AUTH, "x"), |id, digest| {
        seen = Some((id.to_string(), digest.to_string()));
        Ok(())
    });
    let Admission::Held(h) = r else {
        panic!("not held")
    };
    assert_eq!(seen, Some((h.id.clone(), h.digest.clone())));
    assert_eq!(h.id.len(), 32);
    assert_eq!(h.digest.len(), 64);
    assert!(!h.digest.contains("SENTINEL"));
}

#[tokio::test(start_paused = true)]
async fn persist_is_not_called_for_a_refusal() {
    let t = table(1, 1, 60);
    let _a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let mut called = false;
    let r = t.admit("muse", req(SECRET_AUTH, "2"), |_, _| {
        called = true;
        Ok(())
    });
    assert_eq!(refused(r), Code::IdentityCap);
    assert!(!called, "no held record for a refused request");
}

// ---- reload and shutdown ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn reload_drops_only_the_identities_that_are_gone() {
    let t = table(8, 4, 60);
    let a = held(&t, "gone", req(SECRET_AUTH, "1"));
    let a2 = held(&t, "gone", req(SECRET_AUTH, "2"));
    let b = held(&t, "stays", req(SECRET_AUTH, "1"));
    let present: HashSet<String> = ["stays".to_string()].into_iter().collect();
    assert_eq!(t.drop_identities_missing(&present), 2);
    assert_eq!(t.state(&a.id), Some(State::Dropped));
    assert_eq!(t.state(&a2.id), Some(State::Dropped));
    assert_eq!(t.state(&b.id), Some(State::Pending));
    assert_eq!(t.pending_len(), 1);
    assert_eq!(handler(a, Mode::DropIt).await.unwrap(), "dropped");
    // No cooldown: the identity did nothing wrong.
    let _again = held(&t, "gone", req(SECRET_AUTH, "1"));
    // Nothing more to drop for an unchanged set.
    assert_eq!(t.drop_identities_missing(&present), 1);
}

#[tokio::test(start_paused = true)]
async fn drain_answers_shutdown_and_closes_admission() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "1"));
    let b = held(&t, "other", req(SECRET_AUTH, "1"));
    assert_eq!(t.drain_pending(), 2);
    assert_eq!(handler(a, Mode::DropIt).await.unwrap(), "shutdown");
    assert_eq!(handler(b, Mode::DropIt).await.unwrap(), "shutdown");
    assert_eq!(t.pending_len(), 0);
    assert_eq!(
        refused(admit(&t, "muse", req(SECRET_AUTH, "2"))),
        Code::Shutdown
    );
}

#[tokio::test(start_paused = true)]
async fn tombstones_are_bounded() {
    let t = table(8, 4, 0);
    let first = held(&t, "muse", req(SECRET_AUTH, "first"));
    assert_eq!(t.deny(&first.id, "a"), DenyResult::Denied);
    for i in 0..1100 {
        let h = held(&t, "muse", req(SECRET_AUTH, &format!("n{i}")));
        assert!(t.abandon(&h.id));
    }
    assert_eq!(
        t.state(&first.id),
        None,
        "the oldest tombstone was forgotten"
    );
    assert_eq!(t.approve(&first.id, "a").await, ApproveResult::NotFound);
}

// ---- view and Debug ------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn view_omits_credential_values_and_redacts_the_path() {
    let t = table(8, 4, 60);
    let mut r = (*req(SECRET_AUTH, SECRET_BODY)).clone();
    r.path = "/webhooks/123/WEBHOOK-TOKEN/messages".into();
    r.headers.push(("x-custom".into(), b"visible".to_vec()));
    r.headers
        .push(("cookie".into(), b"session=COOKIE-VALUE".to_vec()));
    let h = held(&t, "muse", Arc::new(r));
    let v = t.view(&h.id).unwrap();
    assert_eq!(v.state, State::Pending);
    let c = v.content.as_ref().unwrap();
    assert_eq!(c.path, "/webhooks/123/<redacted>/messages");
    assert_eq!(c.query.as_deref(), Some("wait=true"));
    assert_eq!(c.content_type.as_deref(), Some("application/json"));
    assert_eq!(c.body_len, SECRET_BODY.len());
    assert_eq!(c.body_text, SECRET_BODY);
    assert!(!c.body_lossy);
    assert_eq!(c.digest, h.digest);
    for hd in &c.headers {
        match hd.name.as_str() {
            "authorization" | "x-api-key" | "cookie" => assert!(hd.value.is_none(), "{}", hd.name),
            "content-type" | "x-custom" => assert!(hd.value.is_some(), "{}", hd.name),
            other => panic!("unexpected header {other}"),
        }
    }
    assert!(!c.headers.iter().any(|h| h
        .value
        .as_deref()
        .is_some_and(|v| v.contains("SENTINEL") || v.contains("COOKIE-VALUE"))));
}

#[tokio::test(start_paused = true)]
async fn view_marks_a_body_that_is_not_utf8() {
    let t = table(8, 4, 60);
    let mut r = (*req(SECRET_AUTH, "")).clone();
    r.body = Bytes::from_static(&[0x7b, 0xff, 0xfe, 0x7d]);
    let h = held(&t, "muse", Arc::new(r));
    let c = t.view(&h.id).unwrap().content.unwrap();
    assert!(c.body_lossy);
    assert_eq!(c.body_len, 4);
}

#[tokio::test(start_paused = true)]
async fn view_of_a_decided_entry_has_no_content() {
    let t = table(8, 4, 60);
    let a = held(&t, "muse", req(SECRET_AUTH, "same"));
    let b = held(&t, "muse", req(SECRET_AUTH, "same"));
    let v = t.view(&a.id).unwrap();
    assert_eq!(v.state, State::Superseded);
    assert_eq!(v.superseded_by.as_deref(), Some(b.id.as_str()));
    assert!(v.content.is_none());
    assert!(t.view("unknown").is_none());
}

#[tokio::test(start_paused = true)]
async fn no_secret_or_fingerprint_in_any_debug_output() {
    let t = table(8, 4, 60);
    let r = req(SECRET_AUTH, SECRET_BODY);
    let fp = t.fingerprinter.fingerprint(&r).hex_for_test();
    let h = held(&t, "muse", r.clone());
    let view = t.view(&h.id).unwrap();
    let mut shown = String::new();
    shown.push_str(&format!(
        "{r:?}\n{t:?}\n{h:?}\n{view:?}\n{:?}\n",
        view.content
    ));
    shown.push_str(&format!("{:?}\n", view.content.as_ref().unwrap().headers));
    {
        let g = t.lock();
        for e in g.pending.values() {
            shown.push_str(&format!("{e:?}\n{:?}\n", e.fingerprint));
        }
    }
    shown.push_str(&format!("{:?}\n", t.fingerprinter));
    let id = h.id.clone();
    let task = handler(h, Mode::Send(Confirm::Started));
    // The decision types hold the approver name and a sender, never the request.
    assert_eq!(t.approve(&id, "alice").await, ApproveResult::Success);
    task.await.unwrap();
    shown.push_str(&format!("{:?}\n", Admission::Refused(Code::Cooldown)));
    for secret in [
        SECRET_AUTH,
        "SENTINEL",
        SECRET_BODY,
        SECRET_KEY,
        fp.as_str(),
    ] {
        assert!(!shown.contains(secret), "Debug leaked {secret}");
    }
    assert!(shown.contains("Fingerprint(..)"));
}

#[tokio::test(start_paused = true)]
async fn list_returns_pending_entries_in_admission_order_and_no_decided_ones() {
    let t = table(8, 8, 0);
    let a = held(&t, "x", req("Bot a", "1"));
    let b = held(&t, "x", req("Bot b", "2"));
    let c = held(&t, "y", req("Bot c", "3"));
    let ids = |t: &Table| t.list().into_iter().map(|v| v.id).collect::<Vec<_>>();
    assert_eq!(ids(&t), vec![a.id.clone(), b.id.clone(), c.id.clone()]);
    assert!(t.list().iter().all(|v| v.content.is_some()));
    assert_eq!(t.deny(&b.id, "alice"), DenyResult::Denied);
    assert_eq!(ids(&t), vec![a.id, c.id]);
}

// ---- reserve, persist, commit and the forward claim (design 4.2) ----------------------------

fn policy_yes(_: &str, _: &HeldRequest) -> bool {
    true
}

fn policy_no(_: &str, _: &HeldRequest) -> bool {
    false
}

fn reserved(t: &Arc<Table>, identity: &str, r: Arc<HeldRequest>) -> Reservation {
    t.reserve(identity, r)
        .unwrap_or_else(|c| panic!("refused: {}", c.code_str()))
}

#[tokio::test(start_paused = true)]
async fn a_reservation_counts_toward_the_caps_but_is_invisible() {
    let t = table(2, 2, 0);
    let r1 = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    let r2 = reserved(&t, "muse", req(SECRET_AUTH, "2"));
    assert_eq!(t.reserved_len(), 2);
    // Invisible: not pending, not listed, not viewable, not approvable, not denyable.
    assert_eq!(t.pending_len(), 0);
    assert!(t.list().is_empty());
    assert!(t.view(r1.id()).is_none());
    assert!(t.state(r1.id()).is_none());
    assert_eq!(t.approve(r1.id(), "a").await, ApproveResult::NotFound);
    assert_eq!(t.deny(r1.id(), "a"), DenyResult::NotFound);
    assert!(!t.expire(r1.id()));
    assert!(!t.abandon(r1.id()));
    // Counted: the identity cap and the table cap hold with reservations alone.
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "3")).unwrap_err(),
        Code::IdentityCap
    );
    assert_eq!(
        t.reserve("other", req(SECRET_AUTH, "4")).unwrap_err(),
        Code::TableFull
    );
    drop((r1, r2));
}

#[tokio::test(start_paused = true)]
async fn dropping_a_reservation_releases_its_slot() {
    let t = table(1, 1, 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "2")).unwrap_err(),
        Code::IdentityCap
    );
    // A cancelled handler drops its guard.
    drop(r);
    assert_eq!(t.reserved_len(), 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "2"));
    drop(r);
}

#[tokio::test(start_paused = true)]
async fn commit_makes_the_entry_pending_and_it_then_behaves_like_an_admitted_one() {
    let t = table(4, 2, 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    let (id, digest) = (r.id().to_string(), r.digest().to_string());
    let h = t.commit(r, policy_yes).expect("commit");
    assert_eq!(
        (h.id.as_str(), h.digest.as_str()),
        (id.as_str(), digest.as_str())
    );
    assert_eq!(t.reserved_len(), 0);
    assert_eq!(t.pending_len(), 1);
    assert_eq!(t.state(&id), Some(State::Pending));
    let task = handler(h, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Success);
    assert_eq!(task.await.unwrap(), "approved");
}

#[tokio::test(start_paused = true)]
async fn commit_after_close_rolls_back_with_shutdown() {
    let t = table(4, 2, 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.drain_pending(), 0, "a reservation is not drained");
    assert_eq!(t.commit(r, policy_yes).unwrap_err(), Code::Shutdown);
    assert_eq!(t.reserved_len(), 0);
    assert_eq!(t.pending_len(), 0);
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "2")).unwrap_err(),
        Code::Shutdown
    );
}

#[tokio::test(start_paused = true)]
async fn commit_after_a_policy_change_rolls_back_with_dropped_on_reload() {
    let t = table(4, 2, 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.commit(r, policy_no).unwrap_err(), Code::DroppedOnReload);
    assert_eq!(t.reserved_len(), 0);
    assert_eq!(t.pending_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn reload_and_drain_never_see_a_reservation() {
    let t = table(4, 2, 0);
    let r = reserved(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.drop_all(), 0);
    assert_eq!(t.drop_unless(|_, _| false), 0);
    assert_eq!(t.drop_identities_missing(&HashSet::new()), 0);
    assert_eq!(t.reserved_len(), 1);
    drop(r);
}

#[tokio::test(start_paused = true)]
async fn a_failed_persist_leaves_no_entry_no_cooldown_and_no_supersede() {
    let t = table(4, 2, 60);
    let old = held(&t, "muse", req(SECRET_AUTH, "same"));
    let old_id = old.id.clone();
    // A duplicate takes a reservation; persist fails, so the guard is just dropped.
    let r = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    drop(r);
    assert_eq!(t.state(&old_id), Some(State::Pending), "no supersede");
    assert_eq!(t.pending_len(), 1);
    // No cooldown either: the identity can reserve at once.
    drop(reserved(&t, "muse", req(SECRET_AUTH, "other")));
    drop(old);
}

#[tokio::test(start_paused = true)]
async fn a_duplicate_is_resolved_at_commit_in_commit_order() {
    let t = table(4, 2, 0);
    let first = held(&t, "muse", req(SECRET_AUTH, "same"));
    let first_id = first.id.clone();
    // Two identical requests reserve while the first is pending; the caps are skipped for them.
    let a = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    let b = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    let (a_id, b_id) = (a.id().to_string(), b.id().to_string());
    let ha = t.commit(a, policy_yes).expect("commit a");
    assert_eq!(ha.superseded.as_deref(), Some(first_id.as_str()));
    assert_eq!(t.state(&first_id), Some(State::Superseded));
    let hb = t.commit(b, policy_yes).expect("commit b");
    assert_eq!(hb.superseded.as_deref(), Some(a_id.as_str()));
    assert_eq!(t.state(&a_id), Some(State::Superseded));
    assert_eq!(t.state(&b_id), Some(State::Pending));
    assert_eq!(t.pending_len(), 1);
    drop((first, ha));
}

#[tokio::test(start_paused = true)]
async fn duplicate_reservations_are_bounded_by_the_identity_and_table_caps() {
    // Identity cap: with a pending entry, only `max_per_identity` duplicates may be open at once.
    let t = table(4, 2, 0);
    let first = held(&t, "muse", req(SECRET_AUTH, "same"));
    let a = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    let b = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "same")).unwrap_err(),
        Code::IdentityCap
    );
    assert_eq!(t.reserved_len(), 2);
    // Releasing one frees a slot.
    drop(a);
    drop(reserved(&t, "muse", req(SECRET_AUTH, "same")));
    drop((b, first));

    // Table cap: duplicates of different identities share `max_total` open reservations.
    let t = table(2, 2, 0);
    let f1 = held(&t, "muse", req(SECRET_AUTH, "same"));
    let f2 = held(&t, "other", req(SECRET_AUTH, "same"));
    let a = reserved(&t, "muse", req(SECRET_AUTH, "same"));
    let b = reserved(&t, "other", req(SECRET_AUTH, "same"));
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "same")).unwrap_err(),
        Code::TableFull
    );
    drop((a, b, f1, f2));
}

#[tokio::test(start_paused = true)]
async fn async_reservations_do_not_dedupe_and_check_caps_before_persist() {
    let t = table(2, 2, 0);
    let a = t.reserve_async("muse", req(SECRET_AUTH, "same")).unwrap();
    let b = t.reserve_async("muse", req(SECRET_AUTH, "same")).unwrap();
    // The cap is refused at reserve time, so no `held` is ever persisted for it.
    assert_eq!(
        t.reserve_async("muse", req(SECRET_AUTH, "x")).unwrap_err(),
        Code::IdentityCap
    );
    let ha = t.commit(a, policy_yes).unwrap();
    let hb = t.commit(b, policy_yes).unwrap();
    assert!(ha.superseded.is_none() && hb.superseded.is_none());
    assert_eq!(t.pending_len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_cooldown_refuses_a_reservation() {
    let t = table(4, 2, 60);
    let h = held(&t, "muse", req(SECRET_AUTH, "1"));
    assert_eq!(t.deny(&h.id, "a"), DenyResult::Denied);
    assert_eq!(
        t.reserve("muse", req(SECRET_AUTH, "2")).unwrap_err(),
        Code::Cooldown
    );
    assert_eq!(
        t.reserve_async("muse", req(SECRET_AUTH, "2")).unwrap_err(),
        Code::Cooldown
    );
}

#[tokio::test(start_paused = true)]
async fn a_claim_commits_while_the_table_is_open() {
    let t = table(4, 2, 0);
    let c = t.claim_begin(|| true).expect("begin");
    assert_eq!(t.claiming_len(), 1);
    c.commit(|| true).expect("commit");
    assert_eq!(t.claiming_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_claim_refuses_a_closed_table_and_a_changed_policy_at_begin_and_at_commit() {
    let t = table(4, 2, 0);
    assert_eq!(t.claim_begin(|| false).err(), Some(ClaimRefusal::Policy));
    assert_eq!(t.claiming_len(), 0);
    // Policy changes while the claim waits.
    let c = t.claim_begin(|| true).unwrap();
    assert_eq!(c.commit(|| false), Err(ClaimRefusal::Policy));
    assert_eq!(t.claiming_len(), 0);
    // Shutdown between begin and commit: the claim is not sent.
    let c = t.claim_begin(|| true).unwrap();
    t.drain_pending();
    assert_eq!(c.commit(|| true), Err(ClaimRefusal::Closed));
    assert_eq!(t.claiming_len(), 0);
    assert_eq!(t.claim_begin(|| true).err(), Some(ClaimRefusal::Closed));
}

#[tokio::test(start_paused = true)]
async fn dropping_a_claim_releases_it() {
    let t = table(4, 2, 0);
    let c = t.claim_begin(|| true).unwrap();
    drop(c);
    assert_eq!(t.claiming_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn drain_waits_for_open_claims_for_at_most_the_grace() {
    let t = table(4, 2, 0);
    assert!(t.wait_claims(Duration::from_secs(5)).await, "none open");
    let c = t.claim_begin(|| true).unwrap();
    t.drain_pending();
    // An open claim holds the wait until the grace ends.
    let before = tokio::time::Instant::now();
    assert!(!t.wait_claims(Duration::from_secs(5)).await);
    assert_eq!(before.elapsed(), Duration::from_secs(5));
    // A claim that ends during the wait ends it.
    let t2 = Arc::clone(&t);
    let waiter = tokio::spawn(async move { t2.wait_claims(Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.commit(|| true), Err(ClaimRefusal::Closed));
    assert!(waiter.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn an_approved_entry_in_a_claim_is_invisible_to_the_table() {
    let t = table(4, 2, 0);
    let h = held(&t, "muse", req(SECRET_AUTH, "1"));
    let id = h.id.clone();
    let task = handler(h, Mode::Send(Confirm::Started));
    assert_eq!(t.approve(&id, "a").await, ApproveResult::Success);
    task.await.unwrap();
    let c = t.claim_begin(|| true).unwrap();
    // The approved entry is a tombstone already; the claim adds nothing visible.
    assert_eq!(t.pending_len(), 0);
    assert!(t.list().is_empty());
    assert_eq!(t.approve(&id, "b").await, ApproveResult::AlreadyDecided);
    drop(c);
}
