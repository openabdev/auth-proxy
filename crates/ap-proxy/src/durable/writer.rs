//! The dedicated writer thread and its bounded queue (design 4.2, 4.3).
//!
//! One `std::thread` owns the backend. Requests put jobs in a bounded queue and await an
//! acknowledgement that arrives only after `sync_data` of the line returned `Ok`. The queue is a
//! `Mutex<VecDeque>` with a `Condvar` rather than an `mpsc` channel because a pair of gating
//! records must reserve two slots in one step and the non-waiting share needs counts.
//!
//! Health is derived from atomics (8.2): a gating request never probes the disk and never waits
//! for the writer to tell it the state.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{oneshot, Notify};

use super::backend::SinkBackend;
use super::record::{Envelope, Record};

/// Settings of one sink, from `[audit]` plus the readiness rule of 8.3.
#[derive(Debug, Clone)]
pub struct Params {
    pub channel_capacity: usize,
    pub write_timeout: Duration,
    pub retry: Duration,
    pub max_record_bytes: usize,
    pub max_total_bytes: u64,
    pub shutdown_grace: Duration,
}

/// The state of the sink (4.3). `Recovering` also covers the readiness wait after a `gap` (8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Stuck,
    Failed,
    Recovering,
    Quota,
}

/// Why a durable append did not happen. Never carries an error text (9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendError {
    /// The sink is not `Healthy`, the queue is full, or the sink is shutting down.
    Refused(Health),
    QueueFull,
    ShuttingDown,
    /// The line would exceed `max_record_bytes` (4A item 1).
    TooLarge,
    /// The write or the sync failed, or the sink failed while the job waited.
    Failed,
    /// No acknowledgement within `write_timeout_ms`.
    Timeout,
    /// The writer is gone.
    Gone,
}

/// `last_error_class` of 8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorClass {
    None = 0,
    Write = 1,
    Fsync = 2,
    Enospc = 3,
    Timeout = 4,
    Open = 5,
    Quota = 6,
}

impl ErrorClass {
    fn from_u8(v: u8) -> ErrorClass {
        match v {
            1 => ErrorClass::Write,
            2 => ErrorClass::Fsync,
            3 => ErrorClass::Enospc,
            4 => ErrorClass::Timeout,
            5 => ErrorClass::Open,
            6 => ErrorClass::Quota,
            _ => ErrorClass::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorClass::None => "none",
            ErrorClass::Write => "write",
            ErrorClass::Fsync => "fsync",
            ErrorClass::Enospc => "enospc",
            ErrorClass::Timeout => "timeout",
            ErrorClass::Open => "open",
            ErrorClass::Quota => "quota",
        }
    }
}

/// A snapshot of the counters (8.1). Stage 1 binds no endpoint; tests and the shutdown line read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub write_failures_gating: u64,
    pub write_failures_non_waiting: u64,
    pub refused: u64,
    pub timeouts: u64,
    pub late_acks: u64,
    pub gaps: u64,
    pub dropped: u64,
    pub deny_rate_limited: u64,
    pub cancelled_skipped: u64,
    pub queue_depth: u64,
}

pub(crate) type Ack = Result<u64, AppendError>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Gating,
    NonWaiting,
}

pub(crate) struct Job {
    pub rec: Record,
    pub class: Class,
    pub ack: Option<oneshot::Sender<Ack>>,
    pub cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    non_waiting: usize,
}

/// State shared by the requests and the writer.
pub(crate) struct Shared {
    pub params: Params,
    pub boot: String,
    start: Instant,
    q: Mutex<Queue>,
    cv: Condvar,
    // Health inputs.
    failed: AtomicBool,
    quota: AtomicBool,
    closing: AtomicBool,
    /// 0 while the writer is idle; otherwise the monotonic ms (plus one) when it took its job.
    busy_since: AtomicU64,
    last_error: AtomicU8,
    pub last_durable_seq: AtomicU64,
    pub assigned_seq: AtomicU64,
    // Counters.
    write_failures_gating: AtomicU64,
    write_failures_non_waiting: AtomicU64,
    refused: AtomicU64,
    timeouts: AtomicU64,
    late_acks: AtomicU64,
    gaps: AtomicU64,
    dropped: AtomicU64,
    deny_rate_limited: AtomicU64,
    cancelled_skipped: AtomicU64,
    drained: AtomicBool,
    drained_notify: Notify,
}

impl Shared {
    pub(crate) fn new(params: Params, boot: String) -> Shared {
        Shared {
            params,
            boot,
            start: Instant::now(),
            q: Mutex::new(Queue::default()),
            cv: Condvar::new(),
            failed: AtomicBool::new(false),
            quota: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            busy_since: AtomicU64::new(0),
            last_error: AtomicU8::new(0),
            last_durable_seq: AtomicU64::new(0),
            assigned_seq: AtomicU64::new(0),
            write_failures_gating: AtomicU64::new(0),
            write_failures_non_waiting: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            late_acks: AtomicU64::new(0),
            gaps: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            deny_rate_limited: AtomicU64::new(0),
            cancelled_skipped: AtomicU64::new(0),
            drained: AtomicBool::new(false),
            drained_notify: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.q.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn mono_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    pub(crate) fn envelope(&self, seq: u64) -> Envelope<'_> {
        Envelope {
            boot: &self.boot,
            seq,
            ts_ms: Self::wall_ms(),
            mono_ms: self.mono_ms(),
        }
    }

    /// The state of 4.3, from atomics only. It takes no lock the writer holds.
    pub(crate) fn health(&self) -> Health {
        if self.quota.load(Ordering::SeqCst) {
            return Health::Quota;
        }
        if self.failed.load(Ordering::SeqCst) {
            return Health::Failed;
        }
        let since = self.busy_since.load(Ordering::SeqCst);
        if since != 0 {
            let age = self.mono_ms().saturating_add(1).saturating_sub(since);
            if Duration::from_millis(age) > self.params.write_timeout {
                return Health::Stuck;
            }
        }
        Health::Healthy
    }

    pub(crate) fn last_error(&self) -> ErrorClass {
        ErrorClass::from_u8(self.last_error.load(Ordering::SeqCst))
    }

    pub(crate) fn set_last_error(&self, c: ErrorClass) {
        self.last_error.store(c as u8, Ordering::SeqCst);
    }

    pub(crate) fn counters(&self) -> Counters {
        Counters {
            write_failures_gating: self.write_failures_gating.load(Ordering::SeqCst),
            write_failures_non_waiting: self.write_failures_non_waiting.load(Ordering::SeqCst),
            refused: self.refused.load(Ordering::SeqCst),
            timeouts: self.timeouts.load(Ordering::SeqCst),
            late_acks: self.late_acks.load(Ordering::SeqCst),
            gaps: self.gaps.load(Ordering::SeqCst),
            dropped: self.dropped.load(Ordering::SeqCst),
            deny_rate_limited: self.deny_rate_limited.load(Ordering::SeqCst),
            cancelled_skipped: self.cancelled_skipped.load(Ordering::SeqCst),
            queue_depth: self.lock().jobs.len() as u64,
        }
    }

    pub(crate) fn count_timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn count_non_waiting_drop(&self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
        self.count_failure(Class::NonWaiting);
    }

    pub(crate) fn count_refused(&self) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }

    fn count_failure(&self, class: Class) {
        match class {
            Class::Gating => self.write_failures_gating.fetch_add(1, Ordering::SeqCst),
            Class::NonWaiting => self
                .write_failures_non_waiting
                .fetch_add(1, Ordering::SeqCst),
        };
    }

    /// Queue gating jobs, all or none. Refused at once when the sink is not `Healthy`, when it is
    /// closing, or when fewer than `jobs.len()` slots are free (4.3).
    pub(crate) fn enqueue_gating(&self, jobs: Vec<Job>) -> Result<(), AppendError> {
        let mut q = self.lock();
        if self.closing.load(Ordering::SeqCst) {
            self.count_refused();
            return Err(AppendError::ShuttingDown);
        }
        let h = self.health();
        if h != Health::Healthy {
            self.count_refused();
            return Err(AppendError::Refused(h));
        }
        if q.jobs.len() + jobs.len() > self.params.channel_capacity {
            self.count_refused();
            return Err(AppendError::QueueFull);
        }
        q.jobs.extend(jobs);
        drop(q);
        self.cv.notify_all();
        Ok(())
    }

    /// Queue a non-waiting record. It may use at most half of the queue (4A item 2). A record that
    /// cannot be queued is dropped and counted; the caller never learns (4.7).
    pub(crate) fn enqueue_non_waiting(&self, job: Job) {
        let mut q = self.lock();
        let h = self.health();
        let share = (self.params.channel_capacity / 2).max(1);
        let usable = matches!(h, Health::Healthy | Health::Stuck);
        if self.closing.load(Ordering::SeqCst)
            || !usable
            || q.non_waiting >= share
            || q.jobs.len() >= self.params.channel_capacity
        {
            drop(q);
            self.dropped.fetch_add(1, Ordering::SeqCst);
            self.count_failure(Class::NonWaiting);
            return;
        }
        q.non_waiting += 1;
        q.jobs.push_back(job);
        drop(q);
        self.cv.notify_all();
    }

    pub(crate) fn begin_shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }

    pub(crate) async fn wait_drained(&self, grace: Duration) -> bool {
        let wait = async {
            while !self.drained.load(Ordering::SeqCst) {
                self.drained_notify.notified().await;
            }
        };
        tokio::time::timeout(grace, wait).await.is_ok()
    }
}

/// Notice printed once when the quota latches (4A item 3).
pub const QUOTA_NOTICE: &str =
    "auth-proxy: audit quota reached, durable held-route audit refused until restart";

/// Where the one-line notices go. Tests replace it to count them.
pub type Notice = Arc<dyn Fn(&str) + Send + Sync>;

/// What the writer has to remember between jobs.
#[allow(dead_code)] // `notice`, `segment` and `used` are read by recovery and the quota latch.
pub(crate) struct WriterState {
    pub backend: Box<dyn SinkBackend>,
    pub notice: Notice,
    /// The name of the segment being written.
    pub segment: String,
    /// Bytes of audit files counted so far: the startup scan plus what this boot appended.
    pub used: u64,
}

fn io_class(e: &io::Error, sync: bool) -> ErrorClass {
    if !sync && e.raw_os_error() == Some(libc::ENOSPC) {
        ErrorClass::Enospc
    } else if sync {
        ErrorClass::Fsync
    } else {
        ErrorClass::Write
    }
}

/// The `start` record, written before the writer thread exists (4.8).
pub(crate) fn write_first(backend: &mut dyn SinkBackend, line: &[u8]) -> Result<(), io::Error> {
    write_durably(backend, line).map_err(|(_, e)| e)
}

/// Write the whole line, continuing short writes, then `sync_data`.
fn write_durably(
    backend: &mut dyn SinkBackend,
    line: &[u8],
) -> Result<(), (ErrorClass, io::Error)> {
    let mut off = 0;
    while off < line.len() {
        match backend.write(&line[off..]) {
            Ok(0) => return Err((ErrorClass::Write, io::Error::from(io::ErrorKind::WriteZero))),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err((io_class(&e, false), e)),
        }
    }
    backend.sync_data().map_err(|e| (io_class(&e, true), e))
}

impl Shared {
    fn finish(&self, job: Job, result: Ack) {
        if let Some(tx) = job.ack {
            if tx.send(result).is_err() && result.is_ok() {
                // The requester gave up before the ack: a late success is uncertainty, not loss (4.3).
                self.late_acks.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn take_job(&self, q: &mut Queue) -> Option<Job> {
        let j = q.jobs.pop_front()?;
        if j.class == Class::NonWaiting {
            q.non_waiting -= 1;
        }
        Some(j)
    }

    /// Fail every queued job: the sink failed or latched after they were accepted.
    fn fail_queue(&self, why: AppendError) {
        let jobs: Vec<Job> = {
            let mut q = self.lock();
            q.non_waiting = 0;
            q.jobs.drain(..).collect()
        };
        for j in jobs {
            self.count_failure(j.class);
            if j.class == Class::NonWaiting {
                self.dropped.fetch_add(1, Ordering::SeqCst);
            }
            self.finish(j, Err(why));
        }
    }
}

/// The writer loop. Runs on its own thread until the queue is drained after `begin_shutdown`.
pub(crate) fn run(shared: Arc<Shared>, mut st: WriterState) {
    loop {
        let job = {
            let mut q = shared.lock();
            loop {
                if let Some(j) = shared.take_job(&mut q) {
                    break Some(j);
                }
                if shared.closing.load(Ordering::SeqCst) {
                    break None;
                }
                q = shared.cv.wait(q).unwrap_or_else(|p| p.into_inner());
            }
        };
        let Some(job) = job else { break };
        process(&shared, &mut st, job);
    }
    shared.drained.store(true, Ordering::SeqCst);
    shared.drained_notify.notify_waiters();
    shared.drained_notify.notify_one();
}

fn process(shared: &Shared, st: &mut WriterState, job: Job) {
    if job.cancel.load(Ordering::SeqCst) {
        // The requester gave up before the writer took the job: no seq, nothing written (4.3).
        shared.cancelled_skipped.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if shared.failed.load(Ordering::SeqCst) || shared.quota.load(Ordering::SeqCst) {
        shared.count_failure(job.class);
        shared.finish(job, Err(AppendError::Failed));
        return;
    }
    let seq = shared.assigned_seq.load(Ordering::SeqCst) + 1;
    let line = job.rec.line(&shared.envelope(seq));
    if line.len() > shared.params.max_record_bytes {
        // The requester checked an upper bound, so this is an internal error: refuse or drop.
        shared.count_failure(job.class);
        shared.finish(job, Err(AppendError::TooLarge));
        return;
    }
    shared.assigned_seq.store(seq, Ordering::SeqCst);
    shared
        .busy_since
        .store(shared.mono_ms().saturating_add(1), Ordering::SeqCst);
    let result = write_durably(st.backend.as_mut(), line.as_bytes());
    shared.busy_since.store(0, Ordering::SeqCst);
    match result {
        Ok(()) => {
            shared.last_durable_seq.store(seq, Ordering::SeqCst);
            shared.finish(job, Ok(seq));
        }
        Err((class, _e)) => {
            shared.set_last_error(class);
            shared.failed.store(true, Ordering::SeqCst);
            shared.count_failure(job.class);
            shared.finish(job, Err(AppendError::Failed));
            shared.fail_queue(AppendError::Failed);
        }
    }
}
