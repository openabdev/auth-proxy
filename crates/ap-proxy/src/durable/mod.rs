//! Durable, fail-closed audit for held writes (`docs/design/durable-audit.md`, stage 1).
//!
//! `backend` is the storage seam, `fs` the secure file backend and the startup checks, `record`
//! the record kinds and the size cap, `writer` the dedicated thread and its queue, `failpoints`
//! the test-only kill and pause points, and `fault` the in-memory backend that injects faults in
//! tests. `DurableSink` is the handle the request path holds.

pub mod backend;
pub mod bucket;
pub mod failpoints;
pub mod fs;
pub mod record;
pub mod writer;

// A test fixture: not every knob is used by every test.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod fault;

#[cfg(test)]
mod load_tests;
#[cfg(all(test, unix, feature = "audit-failpoints"))]
mod real_fault_tests;
#[cfg(test)]
mod segment_tests;
#[cfg(test)]
pub(crate) mod writer_tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

use backend::{segment_name, SinkBackend};
use fs::StartupError;
use record::Record;
use writer::{Ack, Class, Job, Shared, WriterState};
pub use writer::{AppendError, Counters, ErrorClass, Health, Notice, Params};

/// Sets the cancel flag of a job when the request future is dropped while it waits (a client
/// disconnect), so the writer skips a job it has not taken yet (4.2).
struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::SeqCst);
        }
    }
}

/// Build the sink the `[audit]` table asks for, or `None` for `best_effort`. Every failure is a
/// startup error (4.8). `agent_uid` is the agent's UID where the profile declares it.
pub fn start_from_config(
    audit: &ap_core::config::Audit,
    agent_uid: Option<u32>,
) -> Result<Option<Arc<DurableSink>>, StartupError> {
    use ap_core::config::AuditMode;
    if audit.mode != AuditMode::FailClosed {
        return Ok(None);
    }
    // SAFETY: a plain getter with no arguments.
    let euid = unsafe { libc::geteuid() };
    fs::check_uid_separation(euid, agent_uid)?;
    let dir = audit
        .dir
        .as_deref()
        .ok_or(StartupError::DirOpen(std::io::ErrorKind::InvalidInput))?;
    let backend = fs::FsBackend::open(dir)?;
    let notice: Notice = Arc::new(|m| eprintln!("{m}"));
    DurableSink::start(Box::new(backend), Params::from_config(audit), notice).map(Some)
}

/// The durable sink: a handle to the writer thread. Cheap to share behind an `Arc`.
pub struct DurableSink {
    shared: Arc<Shared>,
    deny: Mutex<bucket::DenyBucket>,
}

fn random_boot() -> String {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("operating system random source failed");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl DurableSink {
    /// Start over `backend`: scan, create the first segment of this boot, sync the directory,
    /// write and sync the `start` record, then run the writer (4.5, 4.8). Any failure is a startup
    /// error, so the process exits before it listens.
    pub fn start(
        mut backend: Box<dyn SinkBackend>,
        params: Params,
        notice: Notice,
    ) -> Result<Arc<DurableSink>, StartupError> {
        let used = backend
            .used_bytes()
            .map_err(|e| StartupError::Scan(e.kind()))?;
        if used >= params.max_total_bytes {
            return Err(StartupError::QuotaReached);
        }
        let prev = backend
            .prev_tail()
            .map_err(|e| StartupError::Scan(e.kind()))?;
        let boot = random_boot();
        let name = segment_name(&boot, 1);
        backend.create_segment(&name).map_err(|e| {
            if let Some(c) = fs::segment_check_of(&e) {
                StartupError::Segment(c)
            } else if e.kind() == std::io::ErrorKind::AlreadyExists {
                StartupError::SegmentExists
            } else {
                StartupError::SegmentCreate(e.kind())
            }
        })?;
        backend
            .sync_dir()
            .map_err(|e| StartupError::DirSync(e.kind()))?;
        let shared = Arc::new(Shared::new(params, boot));
        let first = Record::start(prev.as_str()).map_err(|_| StartupError::FirstRecord)?;
        let line = first.line(&shared.envelope(1));
        if used.saturating_add(line.len() as u64) > shared.params.max_total_bytes {
            return Err(StartupError::QuotaReached);
        }
        if line.len() > shared.params.max_record_bytes {
            return Err(StartupError::FirstRecord);
        }
        writer::write_first(backend.as_mut(), line.as_bytes())
            .map_err(|_| StartupError::FirstRecord)?;
        shared.assigned_seq.store(1, Ordering::SeqCst);
        shared.last_durable_seq.store(1, Ordering::SeqCst);
        let st = WriterState {
            backend,
            notice,
            segment: name,
            used: used + line.len() as u64,
        };
        let sh = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || writer::run(sh, st))
            .map_err(|_| StartupError::Spawn)?;
        let deny = Mutex::new(bucket::DenyBucket::new(shared.mono_ms()));
        Ok(Arc::new(DurableSink { shared, deny }))
    }

    /// The boot id of this process (16 hex characters).
    pub fn boot(&self) -> &str {
        &self.shared.boot
    }

    pub fn health(&self) -> Health {
        self.shared.health()
    }

    pub fn counters(&self) -> Counters {
        self.shared.counters()
    }

    pub fn last_error(&self) -> ErrorClass {
        self.shared.last_error()
    }

    /// How long shutdown waits for the writer and for open forward claims.
    pub fn shutdown_grace(&self) -> std::time::Duration {
        self.shared.params.shutdown_grace
    }

    /// Test hook: (queued jobs, most bytes they can hold, writer threads started).
    #[cfg(test)]
    pub(crate) fn stats(&self) -> (usize, usize, u64) {
        let (n, b) = self.shared.queue_stats();
        (n, b, self.shared.writer_starts.load(Ordering::SeqCst))
    }

    /// Highest `seq` acknowledged durable in this boot.
    pub fn last_durable_seq(&self) -> u64 {
        self.shared.last_durable_seq.load(Ordering::SeqCst)
    }

    fn check(&self, rec: &Record) -> Result<(), AppendError> {
        rec.check_size(self.shared.params.max_record_bytes)
            .map_err(|_| AppendError::TooLarge)
    }

    /// Append a gating record and wait until it is durable. Returns its `seq`. Fails at once when
    /// the sink is not `Healthy` (4.3); otherwise waits up to `write_timeout_ms`.
    pub async fn append_gating(&self, rec: Record) -> Result<u64, AppendError> {
        self.check(&rec)?;
        let (tx, rx) = oneshot::channel::<Ack>();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_id = self.shared.enqueue_gating(vec![Job {
            id: 0,
            rec,
            class: Class::Gating,
            ack: Some(tx),
            cancel: Arc::clone(&cancel),
            enq_ms: 0,
        }])?;
        self.await_ack(rx, cancel, job_id).await
    }

    /// Append two gating records (`approved`, then `forward_started`) as one pair: both slots are
    /// reserved in one step, and the ack of the second covers both (3.3). Fails at once when the
    /// sink is not `Healthy` or fewer than two slots are free.
    pub async fn append_gating_pair(
        &self,
        first: Record,
        second: Record,
    ) -> Result<u64, AppendError> {
        self.check(&first)?;
        self.check(&second)?;
        let (tx, rx) = oneshot::channel::<Ack>();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_id = self.shared.enqueue_gating(vec![
            Job {
                id: 0,
                rec: first,
                class: Class::Gating,
                ack: None,
                cancel: Arc::clone(&cancel),
                enq_ms: 0,
            },
            Job {
                id: 0,
                rec: second,
                class: Class::Gating,
                ack: Some(tx),
                cancel: Arc::clone(&cancel),
                enq_ms: 0,
            },
        ])?;
        self.await_ack(rx, cancel, job_id).await
    }

    async fn await_ack(
        &self,
        rx: oneshot::Receiver<Ack>,
        cancel: Arc<AtomicBool>,
        job_id: u64,
    ) -> Result<u64, AppendError> {
        let mut guard = CancelOnDrop {
            flag: cancel,
            armed: true,
        };
        let out = match tokio::time::timeout(self.shared.params.write_timeout, rx).await {
            Ok(Ok(ack)) => ack,
            Ok(Err(_)) => Err(AppendError::Gone),
            Err(_) => {
                self.shared.mark_timed_out(job_id);
                self.shared.count_timeout();
                self.shared.set_last_error(ErrorClass::Timeout);
                Err(AppendError::Timeout)
            }
        };
        if out.is_ok() {
            // Acknowledged: nothing to cancel.
            guard.armed = false;
        }
        out
    }

    /// Queue a record without waiting (4.7). It is attempted, counted when it fails, and never
    /// changes what the request sees.
    pub fn append_non_waiting(&self, rec: Record) {
        if self.check(&rec).is_err() {
            self.shared.count_non_waiting_drop();
            return;
        }
        self.shared.enqueue_non_waiting(Job {
            id: 0,
            rec,
            class: Class::NonWaiting,
            ack: None,
            cancel: Arc::new(AtomicBool::new(false)),
            enq_ms: 0,
        });
    }

    /// Count a record that could not be built or queued, so it is visible in the counters (4.7).
    pub fn count_dropped(&self) {
        self.shared.count_non_waiting_drop();
    }

    /// Queue a `deny` record of the held route (4A item 2). Denies pass through a token bucket
    /// (200 per second, burst 400); past it they are counted, and one `deny_rate_limited` record
    /// with the count is written at most once per second. The summary is written by the next
    /// deny after the second has passed, or at shutdown. Never waits and never fails the request.
    pub fn append_deny(&self, rec: Record) {
        let now = self.shared.mono_ms();
        let (verdict, summary) = {
            let mut b = self.deny.lock().unwrap_or_else(|p| p.into_inner());
            let v = b.take(now);
            (v, b.summary_due(now))
        };
        if verdict == bucket::Deny::Limited {
            self.shared.count_deny_rate_limited(1);
        } else {
            self.append_non_waiting(rec);
        }
        if let Some(n) = summary {
            self.write_deny_summary(n);
        }
    }

    fn write_deny_summary(&self, count: u64) {
        match Record::deny_rate_limited(count) {
            Ok(r) => self.append_non_waiting(r),
            Err(_) => self.shared.count_non_waiting_drop(),
        }
    }

    /// Stop accepting, drain the queue and wait up to `shutdown_grace_ms` (4.3). Returns whether
    /// the writer drained. The writer thread is never joined, so a blocked sync cannot stop exit.
    pub async fn shutdown(&self) -> bool {
        let left = {
            let mut b = self.deny.lock().unwrap_or_else(|p| p.into_inner());
            b.take_all(self.shared.mono_ms())
        };
        if let Some(n) = left {
            self.write_deny_summary(n);
        }
        self.shared.begin_shutdown();
        self.shared
            .wait_drained(self.shared.params.shutdown_grace)
            .await
    }
}
