//! The hold path under `audit.mode = "fail_closed"` (`docs/design/durable-audit.md` 3.2, 4.2).
//!
//! Admission is reserve, persist, commit: the table lock is held only for the in-memory steps, and
//! the durable `held` write waits with no lock held. The forward is claimed the same way (see
//! `claim`): `approved` and `forward_started` are one durable pair, acknowledged before the request
//! is handed to the HTTP client, so no connection is opened and no byte is sent unless both are on
//! stable storage.

use super::*;
use crate::durable::record::Record;
use crate::durable::DurableSink;

/// Admit a request in `fail_closed`. `async_mode` picks the reserve step of the async path (caps
/// before `held`, no dedupe). A failed `held` write is `audit_unavailable`: no entry, no
/// notification, no cooldown, no supersede. A commit that finds the table closed or the policy
/// changed rolls back and writes a terminal non-waiting `abandoned`, because `held` is already
/// durable.
pub(super) async fn admit(
    app: &Arc<PtApp>,
    sink: &Arc<DurableSink>,
    ctx: &Ctx,
    identity: &str,
    req: &Arc<HeldRequest>,
    async_mode: bool,
) -> Admission {
    let reserved = if async_mode {
        app.hold.reserve_async(identity, Arc::clone(req))
    } else {
        app.hold.reserve(identity, Arc::clone(req))
    };
    let reservation = match reserved {
        Ok(r) => r,
        Err(code) => return Admission::Refused(code),
    };
    let mut rec = ctx.rec(
        reservation.id(),
        reservation.digest(),
        "held",
        None,
        None,
        None,
    );
    rec.upstream = Some(req.upstream.authority());
    rec.policy_generation = Some(req.generation);
    let Ok(record) = Record::from_hold(&rec) else {
        return Admission::Refused(Code::AuditUnavailable);
    };
    // The reservation guard releases the slot if this future is dropped while it waits.
    if sink.append_gating(record).await.is_err() {
        return Admission::Refused(Code::AuditUnavailable);
    }
    let (id, digest) = (
        reservation.id().to_string(),
        reservation.digest().to_string(),
    );
    match app
        .hold
        .commit(reservation, |identity, req| app.still_holds(identity, req))
    {
        Ok(held) => Admission::Held(held),
        Err(code) => {
            app.hold_record(&ctx.rec(
                &id,
                &digest,
                "abandoned",
                None,
                Some(code.code_str()),
                Some(503),
            ));
            Admission::Refused(code)
        }
    }
}

/// Why the forward claim of `fail_closed` refused. Nothing was connected or sent in any case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// `approved` or `forward_started` is not durable, or could not be queued.
    Audit,
    /// The table was closed. `after_persist`: `forward_started` is already durable, so the
    /// reader needs a terminal `claim_aborted`.
    Shutdown { after_persist: bool },
    /// The policy no longer holds the request (same meaning of `after_persist`).
    Policy { after_persist: bool },
}

/// The forward claim (design 4.2). In order: mark the claim under the table lock (closed check and
/// the policy look), enqueue `approved` and `forward_started` as one pair and wait for the ack of
/// the second with no lock held, then close the claim under the lock (closed and policy again).
/// Only `Ok` allows the caller to build the request and hand it to the HTTP client, so no
/// connection is opened and no request byte is sent before both records are durable.
pub(super) async fn claim(
    app: &Arc<PtApp>,
    sink: &Arc<DurableSink>,
    guard: &Guard,
    req: &Arc<HeldRequest>,
    approver: &str,
) -> Result<(), Refusal> {
    let identity = guard.ctx.identity.as_str();
    let claim = app
        .hold
        .claim_begin(|| app.still_holds(identity, req))
        .map_err(|r| match r {
            crate::hold::ClaimRefusal::Closed => Refusal::Shutdown {
                after_persist: false,
            },
            crate::hold::ClaimRefusal::Policy => Refusal::Policy {
                after_persist: false,
            },
        })?;
    #[cfg(any(test, feature = "matrix-upstream"))]
    app.pause.claiming().await;
    let approved = guard.ctx.rec(
        &guard.id,
        &guard.digest,
        "approved",
        Some(approver),
        None,
        None,
    );
    let started = guard.ctx.rec(
        &guard.id,
        &guard.digest,
        "forward_started",
        None,
        None,
        None,
    );
    let (Ok(approved), Ok(started)) = (Record::from_hold(&approved), Record::from_hold(&started))
    else {
        return Err(Refusal::Audit);
    };
    // Test-only kill point: before D (the `forward_started` of this held write) is written.
    crate::durable::failpoints::hit(crate::durable::failpoints::BEFORE_D);
    // The claim guard releases the claim if this future is dropped while it waits.
    sink.append_gating_pair(approved, started)
        .await
        .map_err(|_| Refusal::Audit)?;
    // Test-only kill point: D is durable and A has not run.
    crate::durable::failpoints::hit(crate::durable::failpoints::D_DURABLE_BEFORE_A);
    claim
        .commit(|| app.still_holds(identity, req))
        .map_err(|r| match r {
            crate::hold::ClaimRefusal::Closed => Refusal::Shutdown {
                after_persist: true,
            },
            crate::hold::ClaimRefusal::Policy => Refusal::Policy {
                after_persist: true,
            },
        })
}

/// Answer the approver, write the terminal record and return the refusal code for the caller to
/// render. The entry's guard has nothing left to record afterwards.
///
/// Known omission: `approved` is part of the gating pair, so when the pair never becomes durable
/// the file holds `held` and a terminal record but no record naming the approver. Writing a
/// non-waiting `approved` here would show an authorization the forward claim did not complete.
pub(super) fn refused(guard: &mut Guard, confirm: &SharedConfirm, r: Refusal) -> Code {
    guard.phase = Phase::Done;
    match r {
        Refusal::Audit => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::AuditUnavailable);
            }
            guard.write(
                "audit_unavailable",
                None,
                Some("audit_unavailable"),
                Some(503),
            );
            Code::AuditUnavailable
        }
        Refusal::Shutdown { after_persist } => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::Abandoned);
            }
            let transition = if after_persist {
                "claim_aborted"
            } else {
                "abandoned_after_approve"
            };
            guard.write(transition, None, Some("shutdown"), Some(503));
            Code::Shutdown
        }
        Refusal::Policy { after_persist } => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::PolicyChanged);
            }
            let transition = if after_persist {
                "claim_aborted"
            } else {
                "dropped_on_reload"
            };
            guard.write(transition, None, Some("dropped_on_reload"), Some(503));
            Code::DroppedOnReload
        }
    }
}
