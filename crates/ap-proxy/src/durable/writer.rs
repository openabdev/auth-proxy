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

use super::backend::{segment_name, SinkBackend};
use super::record::{Envelope, GapInfo, GapReason, Kind, Record};

/// Settings of one sink, from `[audit]` plus the readiness rule of 8.3.
#[derive(Debug, Clone)]
pub struct Params {
    pub channel_capacity: usize,
    pub write_timeout: Duration,
    pub retry: Duration,
    pub max_record_bytes: usize,
    pub max_total_bytes: u64,
    pub group_commit: bool,
    pub group_commit_max_ms: u64,
    pub max_segment_bytes: u64,
    pub shutdown_grace: Duration,
    /// After a `gap` is durable, gating stays refused until this many further writes have been
    /// made durable or `ready_after` has passed, whichever comes first (8.3).
    pub ready_writes: u64,
    pub ready_after: Duration,
}

impl Params {
    /// The values of the config, with the readiness rule of 8.3 (3 writes or 10 seconds).
    pub fn from_config(a: &ap_core::config::Audit) -> Params {
        Params {
            channel_capacity: a.channel_capacity,
            write_timeout: Duration::from_millis(a.write_timeout_ms),
            retry: Duration::from_millis(a.retry_ms),
            max_record_bytes: a.max_record_bytes,
            max_total_bytes: a.max_total_bytes,
            group_commit: a.fsync == Some(ap_core::config::AuditFsync::GroupCommit),
            group_commit_max_ms: a.group_commit_max_ms,
            max_segment_bytes: a.max_segment_bytes,
            shutdown_grace: Duration::from_millis(a.shutdown_grace_ms),
            ready_writes: 3,
            ready_after: Duration::from_secs(10),
        }
    }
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
    /// Monotonic id assigned under the queue lock when enqueued.
    pub id: u64,
    pub rec: Record,
    pub class: Class,
    pub ack: Option<oneshot::Sender<Ack>>,
    pub cancel: Arc<AtomicBool>,
    /// Monotonic ms (plus one) when the job was queued; set by the enqueue functions.
    pub enq_ms: u64,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    non_waiting: usize,
    next_job_id: u64,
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
    /// The sink stays `Failed` until restart (a segment name collided, 4.4 and section 0).
    permanent: AtomicBool,
    /// A recovery attempt is running.
    recovering: AtomicBool,
    /// Monotonic ms (plus one) at which the readiness wait after a `gap` ends; 0 for none.
    ready_deadline_ms: AtomicU64,
    /// Durable writes since the `gap`.
    writes_since_gap: AtomicU64,
    quota: AtomicBool,
    closing: AtomicBool,
    /// 0 while the writer is idle; otherwise the monotonic ms (plus one) at which the job it is
    /// writing was queued, so the age includes the time that job waited for the writer.
    busy_since: AtomicU64,
    /// 0 for an empty queue; otherwise the monotonic ms (plus one) at which the oldest queued job
    /// was queued. Kept under the queue lock, read without it.
    head_since: AtomicU64,
    /// Highest `Job::id` whose gating requester timed out; `Stuck` while `> done_job_id`.
    stuck_through_id: AtomicU64,
    /// Highest `Job::id` the writer finished processing (or drained on failure).
    done_job_id: AtomicU64,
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
    /// Test hook: writer threads that ever started (must stay at one).
    #[cfg(test)]
    pub(crate) writer_starts: AtomicU64,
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
            permanent: AtomicBool::new(false),
            recovering: AtomicBool::new(false),
            ready_deadline_ms: AtomicU64::new(0),
            writes_since_gap: AtomicU64::new(0),
            quota: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            busy_since: AtomicU64::new(0),
            head_since: AtomicU64::new(0),
            stuck_through_id: AtomicU64::new(0),
            done_job_id: AtomicU64::new(0),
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
            #[cfg(test)]
            writer_starts: AtomicU64::new(0),
        }
    }

    /// Test hook: queued jobs and the most bytes they can hold (4A item 1).
    #[cfg(test)]
    pub(crate) fn queue_stats(&self) -> (usize, usize) {
        let q = self.lock();
        (
            q.jobs.len(),
            q.jobs.iter().map(|j| j.rec.max_line_len()).sum(),
        )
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
            return if !self.permanent.load(Ordering::SeqCst)
                && self.recovering.load(Ordering::SeqCst)
            {
                Health::Recovering
            } else {
                Health::Failed
            };
        }
        let deadline = self.ready_deadline_ms.load(Ordering::SeqCst);
        if deadline != 0
            && self.writes_since_gap.load(Ordering::SeqCst) < self.params.ready_writes
            && self.mono_ms().saturating_add(1) < deadline
        {
            // The `gap` is durable; gating waits for the readiness rule of 8.3.
            return Health::Recovering;
        }
        // Read `stuck_through_id` before `done_job_id` so a late completion cannot race into
        // appearing unfinished under SeqCst total order.
        if self.stuck_through_id.load(Ordering::SeqCst) > self.done_job_id.load(Ordering::SeqCst) {
            return Health::Stuck;
        }
        // The oldest unfinished job: the one being written, else the head of the queue. A requester
        // times out `write_timeout` after it queued its job, so the age counts from the enqueue.
        let now = self.mono_ms().saturating_add(1);
        for since in [&self.busy_since, &self.head_since] {
            let since = since.load(Ordering::SeqCst);
            if since != 0
                && Duration::from_millis(now.saturating_sub(since)) >= self.params.write_timeout
            {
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

    pub(crate) fn mark_timed_out(&self, job_id: u64) {
        self.stuck_through_id.fetch_max(job_id, Ordering::SeqCst);
    }

    fn mark_done(&self, job_id: u64) {
        self.done_job_id.fetch_max(job_id, Ordering::SeqCst);
    }

    pub(crate) fn count_timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn count_non_waiting_drop(&self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
        self.count_failure(Class::NonWaiting);
    }

    pub(crate) fn count_deny_rate_limited(&self, n: u64) {
        self.deny_rate_limited.fetch_add(n, Ordering::SeqCst);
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
    /// closing, or when fewer than `jobs.len()` slots are free (4.3). Returns the last job's id.
    pub(crate) fn enqueue_gating(&self, mut jobs: Vec<Job>) -> Result<u64, AppendError> {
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
        let now = self.mono_ms().saturating_add(1);
        let mut last_id = 0;
        for j in &mut jobs {
            q.next_job_id += 1;
            j.id = q.next_job_id;
            j.enq_ms = now;
            last_id = j.id;
        }
        q.jobs.extend(jobs);
        self.refresh_head(&q);
        drop(q);
        self.cv.notify_all();
        Ok(last_id)
    }

    /// Queue a non-waiting record. It may use at most half of the queue (4A item 2). A record that
    /// cannot be queued is dropped and counted; the caller never learns (4.7).
    pub(crate) fn enqueue_non_waiting(&self, mut job: Job) {
        let mut q = self.lock();
        let h = self.health();
        let share = (self.params.channel_capacity / 2).max(1);
        // A record can be queued unless the sink is failed, latched or recovering a segment. The
        // readiness wait after a `gap` also reports `Recovering`, and its writes count toward it.
        let usable = matches!(h, Health::Healthy | Health::Stuck)
            || (h == Health::Recovering && !self.failed.load(Ordering::SeqCst));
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
        q.next_job_id += 1;
        job.id = q.next_job_id;
        job.enq_ms = self.mono_ms().saturating_add(1);
        q.jobs.push_back(job);
        self.refresh_head(&q);
        drop(q);
        self.cv.notify_all();
    }

    pub(crate) fn begin_shutdown(&self) {
        // Store under the queue lock: the writer checks `closing` with the lock held and then
        // waits, so a store outside the lock could slip between its check and its wait and the
        // wake-up would be lost.
        {
            let _q = self.lock();
            self.closing.store(true, Ordering::SeqCst);
        }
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
    write_durably(backend, line, None).map_err(|(_, e)| e)
}

/// Write the whole line, continuing short writes, then `sync_data`.
fn write_durably(
    backend: &mut dyn SinkBackend,
    line: &[u8],
    between: Option<&str>,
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
    if let Some(point) = between {
        // Test-only pause or kill point: the line is written and not yet synced.
        super::failpoints::hit(point);
    }
    backend.sync_data().map_err(|e| (io_class(&e, true), e))
}

impl Shared {
    /// A job that will not be written: counted as a failure of its class, and a non-waiting one
    /// also as dropped. A gating requester learns through its ack.
    fn reject(&self, job: Job, why: AppendError) {
        self.mark_done(job.id);
        self.count_failure(job.class);
        if job.class == Class::NonWaiting {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
        self.finish(job, Err(why));
    }

    fn finish(&self, job: Job, result: Ack) {
        if let Some(tx) = job.ack {
            if tx.send(result).is_err() && result.is_ok() {
                // The requester gave up before the ack: a late success is uncertainty, not loss (4.3).
                self.late_acks.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn refresh_head(&self, q: &Queue) {
        self.head_since
            .store(q.jobs.front().map_or(0, |j| j.enq_ms), Ordering::SeqCst);
    }

    fn take_job(&self, q: &mut Queue) -> Option<Job> {
        let j = q.jobs.pop_front()?;
        if j.class == Class::NonWaiting {
            q.non_waiting -= 1;
        }
        // In flight from here: `busy_since` must be set before the head moves on, so the age of
        // this job never reads as zero in between.
        let since = if j.cancel.load(Ordering::SeqCst) {
            0
        } else {
            j.enq_ms
        };
        self.busy_since.store(since, Ordering::SeqCst);
        self.refresh_head(q);
        Some(j)
    }

    /// Fail every queued job: the sink failed or latched after they were accepted.
    fn fail_queue(&self, why: AppendError) {
        let jobs: Vec<Job> = {
            let mut q = self.lock();
            q.non_waiting = 0;
            self.head_since.store(0, Ordering::SeqCst);
            q.jobs.drain(..).collect()
        };
        if let Some(last) = jobs.last() {
            self.mark_done(last.id);
        }
        for j in jobs {
            self.reject(j, why);
        }
    }
}

/// What the writer remembers about the failure it is recovering from (4.4).
struct Failure {
    reason: GapReason,
    errno: Option<i32>,
    /// `N`: the highest `seq` acknowledged durable.
    last_durable: u64,
    /// `M`: the highest `seq` assigned.
    lost_to: u64,
    next_retry: Instant,
}

enum Next {
    Job(Job),
    Recover,
    Exit,
}

/// The writer loop. Runs on its own thread until the queue is drained after `begin_shutdown`.
pub(crate) fn run(shared: Arc<Shared>, mut st: WriterState) {
    #[cfg(test)]
    shared.writer_starts.fetch_add(1, Ordering::SeqCst);
    let mut failure: Option<Failure> = None;
    loop {
        let next = {
            let mut q = shared.lock();
            loop {
                let failed = shared.failed.load(Ordering::SeqCst);
                let closing = shared.closing.load(Ordering::SeqCst);
                let retrying = failed
                    && !closing
                    && !shared.permanent.load(Ordering::SeqCst)
                    && !shared.quota.load(Ordering::SeqCst);
                let mut wait = None;
                if retrying {
                    let due = failure.as_ref().map_or(Instant::now(), |f| f.next_retry);
                    let now = Instant::now();
                    if now >= due {
                        break Next::Recover;
                    }
                    wait = Some(due - now);
                }
                if let Some(j) = shared.take_job(&mut q) {
                    break Next::Job(j);
                }
                if closing {
                    break Next::Exit;
                }
                q = match wait {
                    Some(d) => {
                        shared
                            .cv
                            .wait_timeout(q, d)
                            .unwrap_or_else(|p| p.into_inner())
                            .0
                    }
                    None => shared.cv.wait(q).unwrap_or_else(|p| p.into_inner()),
                };
            }
        };
        match next {
            Next::Job(job) => {
                process(&shared, &mut st, &mut failure, job);
                shared.busy_since.store(0, Ordering::SeqCst);
            }
            Next::Recover => recover(&shared, &mut st, &mut failure),
            Next::Exit => break,
        }
    }
    shared.drained.store(true, Ordering::SeqCst);
    shared.drained_notify.notify_waiters();
    shared.drained_notify.notify_one();
}

fn process(shared: &Shared, st: &mut WriterState, failure: &mut Option<Failure>, job: Job) {
    if job.cancel.load(Ordering::SeqCst) {
        // The requester gave up before the writer took the job: no seq, nothing written (4.3).
        shared.cancelled_skipped.fetch_add(1, Ordering::SeqCst);
        shared.mark_done(job.id);
        return;
    }
    if shared.failed.load(Ordering::SeqCst) || shared.quota.load(Ordering::SeqCst) {
        shared.reject(job, AppendError::Failed);
        return;
    }
    let seq = shared.assigned_seq.load(Ordering::SeqCst) + 1;
    let line = job.rec.line(&shared.envelope(seq));
    if line.len() > shared.params.max_record_bytes {
        // The requester checked an upper bound, so this is an internal error: refuse or drop.
        shared.reject(job, AppendError::TooLarge);
        return;
    }
    if st.used.saturating_add(line.len() as u64) > shared.params.max_total_bytes {
        // The next record would exceed the quota: it is not written and takes no seq (4A item 3).
        latch_quota(shared, st);
        shared.reject(job, AppendError::Refused(Health::Quota));
        shared.fail_queue(AppendError::Refused(Health::Quota));
        return;
    }
    shared.assigned_seq.store(seq, Ordering::SeqCst);
    // The failpoint of 7.1 "D written, not synced" is the `forward_started` line of a held write.
    let between =
        (job.rec.kind == Kind::ForwardStarted).then_some(super::failpoints::D_WRITTEN_NOT_SYNCED);
    let result = write_durably(st.backend.as_mut(), line.as_bytes(), between);
    shared.busy_since.store(0, Ordering::SeqCst);
    match result {
        Ok(()) => {
            st.used = st.used.saturating_add(line.len() as u64);
            shared.last_durable_seq.store(seq, Ordering::SeqCst);
            shared.writes_since_gap.fetch_add(1, Ordering::SeqCst);
            shared.mark_done(job.id);
            shared.finish(job, Ok(seq));
        }
        Err((class, e)) => {
            st.used = st.used.saturating_add(line.len() as u64);
            // The descriptor is untrusted from here: no retry of `sync_data` on it (4.4).
            *failure = Some(Failure {
                reason: gap_reason(class),
                errno: e.raw_os_error(),
                last_durable: shared.last_durable_seq.load(Ordering::SeqCst),
                lost_to: seq,
                next_retry: Instant::now() + shared.params.retry,
            });
            shared.set_last_error(class);
            shared.failed.store(true, Ordering::SeqCst);
            shared.reject(job, AppendError::Failed);
            shared.fail_queue(AppendError::Failed);
        }
    }
}

/// Latch the quota until restart: no further attempt, nothing deleted, one line on stderr.
fn latch_quota(shared: &Shared, st: &WriterState) {
    shared.set_last_error(ErrorClass::Quota);
    if !shared.quota.swap(true, Ordering::SeqCst) {
        (st.notice)(QUOTA_NOTICE);
    }
}

fn gap_reason(c: ErrorClass) -> GapReason {
    match c {
        ErrorClass::Enospc => GapReason::Enospc,
        ErrorClass::Fsync => GapReason::Fsync,
        ErrorClass::Timeout => GapReason::Timeout,
        ErrorClass::Open => GapReason::Open,
        _ => GapReason::Write,
    }
}

/// One recovery attempt (4.4): close the old descriptor, create the next segment named for
/// `M + 1`, sync the directory, write the `gap` as seq `M + 1` and sync it. Any failure leaves the
/// sink `Failed` until the next attempt; a name collision leaves it `Failed` until restart.
fn recover(shared: &Shared, st: &mut WriterState, failure: &mut Option<Failure>) {
    let Some(f) = failure.as_mut() else { return };
    f.next_retry = Instant::now() + shared.params.retry;
    shared.recovering.store(true, Ordering::SeqCst);
    let outcome = try_recover(shared, st, f);
    shared.recovering.store(false, Ordering::SeqCst);
    match outcome {
        Ok(()) => {
            *failure = None;
        }
        Err(Recovery::Retry(class)) => shared.set_last_error(class),
        Err(Recovery::Quota) => {
            // Latched: the sink is `Quota`, which outranks `Failed`, and nothing is retried.
            *failure = None;
            shared.failed.store(false, Ordering::SeqCst);
        }
        Err(Recovery::Permanent) => {
            shared.set_last_error(ErrorClass::Open);
            shared.permanent.store(true, Ordering::SeqCst);
        }
    }
}

enum Recovery {
    Retry(ErrorClass),
    Permanent,
    Quota,
}

fn try_recover(shared: &Shared, st: &mut WriterState, f: &Failure) -> Result<(), Recovery> {
    st.backend.close_segment();
    let gap_seq = f.lost_to + 1;
    let name = segment_name(&shared.boot, gap_seq);
    let rec = Record::gap(&GapInfo {
        reason: f.reason,
        errno: f.errno,
        last_durable_seq: f.last_durable,
        lost_to_seq: f.lost_to,
        prev_segment: &st.segment,
    })
    .map_err(|_| Recovery::Retry(ErrorClass::Write))?;
    let line = rec.line(&shared.envelope(gap_seq));
    if st.used.saturating_add(line.len() as u64) > shared.params.max_total_bytes {
        // A quota trip is not a recovery failure and is not retried (4.4 step 5).
        latch_quota(shared, st);
        return Err(Recovery::Quota);
    }
    if let Err(e) = st.backend.create_segment(&name) {
        return Err(if e.kind() == io::ErrorKind::AlreadyExists {
            Recovery::Permanent
        } else {
            Recovery::Retry(ErrorClass::Open)
        });
    }
    st.backend
        .sync_dir()
        .map_err(|_| Recovery::Retry(ErrorClass::Open))?;
    shared.assigned_seq.store(gap_seq, Ordering::SeqCst);
    write_durably(st.backend.as_mut(), line.as_bytes(), None)
        .map_err(|(c, _)| Recovery::Retry(c))?;
    st.used = st.used.saturating_add(line.len() as u64);
    st.segment = name;
    shared.last_durable_seq.store(gap_seq, Ordering::SeqCst);
    shared.gaps.fetch_add(1, Ordering::SeqCst);
    shared.writes_since_gap.store(0, Ordering::SeqCst);
    let ready =
        shared.mono_ms() + u64::try_from(shared.params.ready_after.as_millis()).unwrap_or(u64::MAX);
    shared
        .ready_deadline_ms
        .store(ready.saturating_add(1), Ordering::SeqCst);
    shared.failed.store(false, Ordering::SeqCst);
    Ok(())
}
