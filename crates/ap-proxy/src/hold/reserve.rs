//! Reserve, persist, commit admission and the forward claim, for `audit.mode = "fail_closed"`
//! (`docs/design/durable-audit.md` 4.2).
//!
//! The durable `held` and `forward_started` writes take milliseconds and must not run under the
//! table lock. Admission is therefore three steps. [`Table::reserve`] takes the lock, runs the
//! checks and counts a reservation toward the caps. The caller then persists `held` with no lock
//! held. [`Table::commit`] takes the lock again, re-checks that the table is open and the policy
//! still holds the request, and only then makes the entry visible.
//!
//! A reservation is not in `pending`, so `list`, `view`, `approve`, supersede, reload and
//! `drain_pending` never see it. A [`Reservation`] is an RAII guard: a handler that is cancelled
//! releases it. The forward claim works the same way: [`Table::claim_begin`] marks a claim,
//! [`Claim::commit`] re-checks, and [`Table::wait_claims`] lets shutdown wait for open claims.
//!
//! `admit`, `admit_async` and `claim_start` stay as they are for `best_effort`.

use super::*;

/// How a reservation was taken, which decides what commit does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// Blocking path: fingerprint dedupe and supersede at commit.
    Blocking,
    /// Async path: every request is its own entry.
    Async,
}

/// A slot counted toward the caps, with no visible entry yet.
pub struct Reservation {
    table: Arc<Table>,
    id: String,
    identity: String,
    digest: String,
    fingerprint: digest::Fingerprint,
    req: Arc<HeldRequest>,
    mode: Mode,
    armed: bool,
}

impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl Reservation {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The audit digest, for the `held` record.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            self.table.lock().reserved.remove(&self.id);
        }
    }
}

/// Why a claim was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// The table was closed (shutdown).
    Closed,
    /// The policy no longer holds this request.
    Policy,
}

/// An open forward claim: the entry is `Claiming`, a state kept as a counter because
/// `approve` already moved the entry out of `pending`. Dropping it without `commit` releases it.
pub struct Claim {
    table: Arc<Table>,
    armed: bool,
}

impl Claim {
    /// Close the claim under the table lock. The table must still be open and `policy_ok` (read
    /// at the call) must still hold; otherwise nothing may be connected or sent.
    pub fn commit(mut self, policy_ok: impl FnOnce() -> bool) -> Result<(), ClaimRefusal> {
        let g = self.table.lock();
        let outcome = if g.closed {
            Err(ClaimRefusal::Closed)
        } else if !policy_ok() {
            Err(ClaimRefusal::Policy)
        } else {
            Ok(())
        };
        drop(g);
        self.armed = false;
        self.table.release_claim();
        outcome
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if self.armed {
            self.table.release_claim();
        }
    }
}

impl Table {
    /// Number of reservations, for tests and health.
    pub fn reserved_len(&self) -> usize {
        self.lock().reserved.len()
    }

    /// Number of open forward claims.
    pub fn claiming_len(&self) -> usize {
        self.lock().claiming
    }

    fn release_claim(&self) {
        let mut g = self.lock();
        g.claiming = g.claiming.saturating_sub(1);
        let idle = g.claiming == 0;
        drop(g);
        if idle {
            self.claims_idle.notify_waiters();
        }
    }

    /// Step 1 of admission on the blocking path: the closed, cooldown, duplicate and cap checks of
    /// [`Table::admit`], then a reservation that counts toward the caps. A request that duplicates
    /// a pending entry skips the pending count, as `admit` does, but its open reservation is
    /// bounded by the identity and table caps; the duplicate is resolved at commit.
    pub fn reserve(
        self: &Arc<Self>,
        identity: &str,
        req: Arc<HeldRequest>,
    ) -> Result<Reservation, Code> {
        let fingerprint = self.fingerprinter.fingerprint(&req);
        let digest = digest::audit_digest(&req);
        let now = Instant::now();
        let mut g = self.lock();
        if g.closed {
            return Err(Code::Shutdown);
        }
        g.cooldown.retain(|_, until| *until > now);
        if g.cooldown.contains_key(identity) {
            return Err(Code::Cooldown);
        }
        let duplicate = g
            .pending
            .values()
            .any(|e| e.identity == identity && e.fingerprint == fingerprint);
        if duplicate {
            self.check_duplicate_caps(&g, identity)?;
        } else {
            self.check_caps(&g, identity)?;
        }
        Ok(self.take(&mut g, identity, req, digest, fingerprint, Mode::Blocking))
    }

    /// Step 1 of admission on the async path: closed, cooldown and caps, in that order, before the
    /// `held` record is persisted, so a cap refusal needs no `abandoned`. No dedupe.
    pub fn reserve_async(
        self: &Arc<Self>,
        identity: &str,
        req: Arc<HeldRequest>,
    ) -> Result<Reservation, Code> {
        let fingerprint = self.fingerprinter.fingerprint(&req);
        let digest = digest::audit_digest(&req);
        let now = Instant::now();
        let mut g = self.lock();
        if g.closed {
            return Err(Code::Shutdown);
        }
        g.cooldown.retain(|_, until| *until > now);
        if g.cooldown.contains_key(identity) {
            return Err(Code::Cooldown);
        }
        self.check_caps(&g, identity)?;
        Ok(self.take(&mut g, identity, req, digest, fingerprint, Mode::Async))
    }

    /// A duplicate of a pending entry replaces it at commit, so it adds no pending entry and is
    /// exempt from the pending count. The reservation itself holds a full request while the
    /// durable write runs, so open reservations are bounded by the same limits.
    fn check_duplicate_caps(&self, g: &Inner, identity: &str) -> Result<(), Code> {
        let own = g.reserved.values().filter(|i| *i == identity).count();
        if own >= self.limits.max_per_identity {
            return Err(Code::IdentityCap);
        }
        if g.reserved.len() >= self.limits.max_total {
            return Err(Code::TableFull);
        }
        Ok(())
    }

    /// Pending entries plus reservations against the caps.
    fn check_caps(&self, g: &Inner, identity: &str) -> Result<(), Code> {
        let own = g
            .pending
            .values()
            .filter(|e| e.identity == identity)
            .count()
            + g.reserved.values().filter(|i| *i == identity).count();
        if own >= self.limits.max_per_identity {
            return Err(Code::IdentityCap);
        }
        if g.pending.len() + g.reserved.len() >= self.limits.max_total {
            return Err(Code::TableFull);
        }
        Ok(())
    }

    fn take(
        self: &Arc<Self>,
        g: &mut Inner,
        identity: &str,
        req: Arc<HeldRequest>,
        digest: String,
        fingerprint: digest::Fingerprint,
        mode: Mode,
    ) -> Reservation {
        let id = digest::random_hex(16);
        g.reserved.insert(id.clone(), identity.to_string());
        Reservation {
            table: Arc::clone(self),
            id,
            identity: identity.to_string(),
            digest,
            fingerprint,
            req,
            mode,
            armed: true,
        }
    }

    /// Step 3 of admission: under the lock, re-check that the table is open and, through
    /// `still_held` (which must read the policy itself, when called), that the policy still holds
    /// the request. On success the entry becomes `Pending`; on the blocking path a duplicate is
    /// superseded now, in commit order. On failure the reservation is rolled back and the refusal
    /// is `Shutdown`, `DroppedOnReload` or a cap code. The caller then writes a terminal
    /// `abandoned` record, because `held` is already durable.
    pub fn commit(
        &self,
        mut r: Reservation,
        still_held: impl FnOnce(&str, &HeldRequest) -> bool,
    ) -> Result<Held, Code> {
        let now = Instant::now();
        let mut g = self.lock();
        // The reservation leaves the counters either way.
        g.reserved.remove(&r.id);
        r.armed = false;
        if g.closed {
            return Err(Code::Shutdown);
        }
        if !still_held(&r.identity, &r.req) {
            return Err(Code::DroppedOnReload);
        }
        let duplicate = if r.mode == Mode::Blocking {
            g.pending
                .iter()
                .find(|(_, e)| e.identity == r.identity && e.fingerprint == r.fingerprint)
                .map(|(id, _)| id.clone())
        } else {
            None
        };
        if duplicate.is_none() && r.mode == Mode::Blocking {
            // The caps were checked at reserve time against the table as it was then. Another
            // commit may have taken the slot since (a reservation that skipped the caps because
            // it duplicated an entry that has since gone), so check once more.
            self.check_caps(&g, &r.identity)?;
        }
        let id = r.id.clone();
        if let Some(old_id) = &duplicate {
            if let Some(mut old) = g.finish(old_id, State::Superseded, Some(id.clone())) {
                if let Some(tx) = old.tx.take() {
                    let _ = tx.send(Decision::Superseded { newest: id.clone() });
                }
            }
            for d in g.done.values_mut() {
                if d.superseded_by.as_deref() == Some(old_id.as_str()) {
                    d.superseded_by = Some(id.clone());
                }
            }
        }
        let nonce = digest::random_hex(12);
        let view_token = digest::random_hex(16);
        let (tx, rx) = oneshot::channel();
        let seq = g.next_seq;
        g.next_seq += 1;
        g.pending.insert(
            id.clone(),
            Entry {
                seq,
                held_at: now,
                identity: r.identity.clone(),
                fingerprint: r.fingerprint.clone(),
                digest: r.digest.clone(),
                req: Arc::clone(&r.req),
                tx: Some(tx),
                nonce: nonce.clone(),
                view_token: view_token.clone(),
            },
        );
        Ok(Held {
            id,
            digest: r.digest.clone(),
            decision: rx,
            superseded: duplicate,
            nonce,
            view_token,
        })
    }

    /// Step 1 of the forward claim: under the lock, the table must be open and `policy_ok` (read
    /// at the call) must hold. The returned [`Claim`] counts as open until it is committed or
    /// dropped. Nothing is written or connected here.
    pub fn claim_begin(
        self: &Arc<Self>,
        policy_ok: impl FnOnce() -> bool,
    ) -> Result<Claim, ClaimRefusal> {
        let mut g = self.lock();
        if g.closed {
            return Err(ClaimRefusal::Closed);
        }
        if !policy_ok() {
            return Err(ClaimRefusal::Policy);
        }
        g.claiming += 1;
        Ok(Claim {
            table: Arc::clone(self),
            armed: true,
        })
    }

    /// Wait until no claim is open, for at most `grace`. Returns whether none is. Called after
    /// `drain_pending` at shutdown: a claim still open at the deadline is not sent, because its
    /// commit meets the closed table.
    pub async fn wait_claims(&self, grace: Duration) -> bool {
        let wait = async {
            loop {
                let n = self.claims_idle.notified();
                tokio::pin!(n);
                n.as_mut().enable();
                if self.lock().claiming == 0 {
                    return;
                }
                n.await;
            }
        };
        tokio::time::timeout(grace, wait).await.is_ok()
    }
}
