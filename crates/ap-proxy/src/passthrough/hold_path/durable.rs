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
