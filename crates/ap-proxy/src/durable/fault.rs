//! An in-memory `SinkBackend` that injects faults, for the tests of the writer and the hold path.
//!
//! The backend keeps every segment in memory with a durability model: bytes are "synced" only
//! after `sync_data`, and a segment's name is durable only after `sync_dir`. `crash_image` gives
//! the files a crash at that moment would leave (strictly: only durable bytes of durable names).
//! Every call is logged with a stamp from a counter the test can share with a mock upstream, which
//! is how the order test of design section 10 compares a sync with a TCP accept.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use super::backend::{classify_tail, is_segment_name, PrevTail, SinkBackend};

/// One call on the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    UsedBytes,
    PrevTail,
    Create(String),
    SyncDir,
    /// Bytes asked for, and bytes accepted.
    Write(usize, usize),
    SyncData,
    Close,
    FreeSpace,
}

impl Call {
    fn kind(&self) -> &'static str {
        match self {
            Call::UsedBytes => "used_bytes",
            Call::PrevTail => "prev_tail",
            Call::Create(_) => "create",
            Call::SyncDir => "sync_dir",
            Call::Write(..) => "write",
            Call::SyncData => "sync_data",
            Call::Close => "close",
            Call::FreeSpace => "free_space",
        }
    }
}

/// What the next `write` does.
#[derive(Debug, Clone)]
pub enum WriteAct {
    /// Accept everything.
    Ok,
    /// Accept the first `n` bytes, and report `n` (a short write).
    Short(usize),
    /// Accept the first `n` bytes, report `n`, and fail every write after it with `errno`.
    ShortThenErr(usize, i32),
    Err(i32),
    /// Wait for `release`, then do what `release` says.
    Block,
}

/// What the next `sync_data` does.
#[derive(Debug, Clone)]
pub enum SyncAct {
    Ok,
    Err(i32),
    Block,
}

/// What a blocked call does when released.
#[derive(Debug, Clone, Copy)]
pub enum Release {
    Ok,
    Err(i32),
}

#[derive(Default)]
struct MemFile {
    data: Vec<u8>,
    synced: usize,
    name_durable: bool,
    /// Creation order, standing in for the modification time.
    order: u64,
}

#[derive(Default)]
struct Inner {
    files: BTreeMap<String, MemFile>,
    current: Option<String>,
    log: Vec<(u64, Call)>,
    writes: VecDeque<WriteAct>,
    fail_writes_with: Option<i32>,
    syncs: VecDeque<SyncAct>,
    sync_dirs: VecDeque<Result<(), i32>>,
    creates: VecDeque<Result<(), i32>>,
    release: Option<Release>,
    blocked: usize,
    crash_after: Option<(&'static str, usize)>,
    crashed: bool,
    free: u64,
    next_order: u64,
}

/// The shared handle. Clone it: one clone goes to the writer as its backend, the test keeps the
/// other.
#[derive(Clone)]
pub struct MemFs {
    inner: Arc<Mutex<Inner>>,
    cv: Arc<Condvar>,
    clock: Arc<AtomicU64>,
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

impl MemFs {
    pub fn new() -> MemFs {
        MemFs::with_clock(Arc::new(AtomicU64::new(0)))
    }

    /// A backend that stamps its calls from `clock`.
    pub fn with_clock(clock: Arc<AtomicU64>) -> MemFs {
        let inner = Inner {
            free: u64::MAX,
            ..Inner::default()
        };
        MemFs {
            inner: Arc::new(Mutex::new(inner)),
            cv: Arc::new(Condvar::new()),
            clock,
        }
    }

    /// The files of an earlier boot, as a restart finds them. They are durable.
    pub fn with_files(files: BTreeMap<String, Vec<u8>>) -> MemFs {
        let fs = MemFs::new();
        {
            let mut g = fs.inner.lock().unwrap();
            for (name, data) in files {
                let order = g.next_order;
                g.next_order += 1;
                let synced = data.len();
                g.files.insert(
                    name,
                    MemFile {
                        data,
                        synced,
                        name_durable: true,
                        order,
                    },
                );
            }
        }
        fs
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take the next stamp of the shared clock.
    pub fn stamp(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::SeqCst) + 1
    }

    // ---- scripts

    pub fn script_write(&self, acts: impl IntoIterator<Item = WriteAct>) {
        self.lock().writes.extend(acts);
    }

    pub fn script_sync(&self, acts: impl IntoIterator<Item = SyncAct>) {
        self.lock().syncs.extend(acts);
    }

    pub fn script_sync_dir(&self, acts: impl IntoIterator<Item = Result<(), i32>>) {
        self.lock().sync_dirs.extend(acts);
    }

    pub fn script_create(&self, acts: impl IntoIterator<Item = Result<(), i32>>) {
        self.lock().creates.extend(acts);
    }

    /// Fail every `sync_data` from now on with `errno`, until `clear_faults`.
    pub fn fail_syncs_forever(&self, code: i32) {
        let mut g = self.lock();
        g.syncs.clear();
        for _ in 0..4096 {
            g.syncs.push_back(SyncAct::Err(code));
        }
    }

    /// Fail every write from now on with `errno`, until `clear_faults`.
    pub fn fail_writes_forever(&self, code: i32) {
        self.lock().fail_writes_with = Some(code);
    }

    pub fn clear_faults(&self) {
        let mut g = self.lock();
        g.writes.clear();
        g.syncs.clear();
        g.sync_dirs.clear();
        g.creates.clear();
        g.fail_writes_with = None;
    }

    pub fn set_free_space(&self, bytes: u64) {
        self.lock().free = bytes;
    }

    /// Let a blocked call go on, with `how`.
    pub fn release(&self, how: Release) {
        let mut g = self.lock();
        g.release = Some(how);
        drop(g);
        self.cv.notify_all();
    }

    /// Number of calls waiting in a `Block`.
    pub fn blocked(&self) -> usize {
        self.lock().blocked
    }

    /// Mark the backend crashed after the `nth` (1-based) call of `kind` returns. Every later
    /// call fails with `EIO`, and `crash_image` shows what was durable at that moment.
    pub fn crash_after(&self, kind: &'static str, nth: usize) {
        self.lock().crash_after = Some((kind, nth));
    }

    pub fn crashed(&self) -> bool {
        self.lock().crashed
    }

    // ---- inspection

    pub fn log(&self) -> Vec<(u64, Call)> {
        self.lock().log.clone()
    }

    pub fn calls(&self) -> Vec<Call> {
        self.lock().log.iter().map(|(_, c)| c.clone()).collect()
    }

    pub fn count(&self, kind: &str) -> usize {
        self.lock()
            .log
            .iter()
            .filter(|(_, c)| c.kind() == kind)
            .count()
    }

    /// Stamp of the first call that matches `f`.
    pub fn first_stamp(&self, f: impl Fn(&Call) -> bool) -> Option<u64> {
        self.lock().log.iter().find(|(_, c)| f(c)).map(|(s, _)| *s)
    }

    /// Everything written to each segment, durable or not.
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        self.lock()
            .files
            .iter()
            .map(|(k, f)| (k.clone(), f.data.clone()))
            .collect()
    }

    /// The text of every line of every segment, in name order.
    pub fn lines(&self) -> Vec<String> {
        self.files()
            .values()
            .flat_map(|d| {
                String::from_utf8_lossy(d)
                    .lines()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The lines as JSON values, skipping an unparsable (torn) line.
    pub fn records(&self) -> Vec<serde_json::Value> {
        self.lines()
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// The files a crash now would leave, strictly: a file only if its name was synced, and only
    /// its synced bytes.
    pub fn crash_image(&self) -> BTreeMap<String, Vec<u8>> {
        self.lock()
            .files
            .iter()
            .filter(|(_, f)| f.name_durable)
            .map(|(k, f)| (k.clone(), f.data[..f.synced].to_vec()))
            .collect()
    }

    // ---- plumbing

    fn record(&self, g: &mut Inner, call: Call) {
        let stamp = self.stamp();
        g.log.push((stamp, call));
    }

    /// Mark the crash if the call that just finished is the one `crash_after` names.
    fn maybe_crash(g: &mut Inner, kind: &str) {
        if let Some((k, n)) = g.crash_after {
            if k == kind && g.log.iter().filter(|(_, c)| c.kind() == kind).count() == n {
                g.crashed = true;
                g.crash_after = None;
            }
        }
    }

    /// Wait until released. Returns what the release said.
    fn wait_release(&self, mut g: std::sync::MutexGuard<'_, Inner>) -> Release {
        g.blocked += 1;
        while g.release.is_none() {
            g = self.cv.wait(g).unwrap_or_else(|p| p.into_inner());
        }
        g.blocked -= 1;
        g.release.take().unwrap_or(Release::Ok)
    }
}

impl Default for MemFs {
    fn default() -> Self {
        MemFs::new()
    }
}

impl SinkBackend for MemFs {
    fn used_bytes(&mut self) -> io::Result<u64> {
        let mut g = self.lock();
        self.record(&mut g, Call::UsedBytes);
        Ok(g.files
            .iter()
            .filter(|(k, _)| is_segment_name(k))
            .map(|(_, f)| f.data.len() as u64)
            .sum())
    }

    fn prev_tail(&mut self) -> io::Result<PrevTail> {
        let mut g = self.lock();
        self.record(&mut g, Call::PrevTail);
        let newest = g
            .files
            .iter()
            .filter(|(k, _)| is_segment_name(k))
            .max_by(|a, b| (a.1.order, a.0).cmp(&(b.1.order, b.0)));
        Ok(match newest {
            Some((_, f)) => classify_tail(&f.data),
            None => PrevTail::None,
        })
    }

    fn create_segment(&mut self, name: &str) -> io::Result<()> {
        let mut g = self.lock();
        self.record(&mut g, Call::Close);
        g.current = None;
        self.record(&mut g, Call::Create(name.to_string()));
        if g.crashed {
            return Err(errno(libc::EIO));
        }
        if let Some(Err(code)) = g.creates.pop_front() {
            return Err(errno(code));
        }
        if g.files.contains_key(name) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let order = g.next_order;
        g.next_order += 1;
        g.files.insert(
            name.to_string(),
            MemFile {
                order,
                ..MemFile::default()
            },
        );
        g.current = Some(name.to_string());
        Self::maybe_crash(&mut g, "create");
        Ok(())
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        let mut g = self.lock();
        self.record(&mut g, Call::SyncDir);
        if g.crashed {
            return Err(errno(libc::EIO));
        }
        if let Some(Err(code)) = g.sync_dirs.pop_front() {
            return Err(errno(code));
        }
        for f in g.files.values_mut() {
            f.name_durable = true;
        }
        Self::maybe_crash(&mut g, "sync_dir");
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut g = self.lock();
        if g.crashed {
            self.record(&mut g, Call::Write(buf.len(), 0));
            return Err(errno(libc::EIO));
        }
        let mut act = match g.writes.pop_front() {
            Some(a) => a,
            None => match g.fail_writes_with {
                Some(code) => WriteAct::Err(code),
                None => WriteAct::Ok,
            },
        };
        if matches!(act, WriteAct::Block) {
            let how = self.wait_release(g);
            g = self.lock();
            act = match how {
                Release::Ok => WriteAct::Ok,
                Release::Err(code) => WriteAct::Err(code),
            };
        }
        let take = match act {
            WriteAct::Ok | WriteAct::Block => buf.len(),
            WriteAct::Short(n) => n.min(buf.len()),
            WriteAct::ShortThenErr(n, code) => {
                g.fail_writes_with = Some(code);
                n.min(buf.len())
            }
            WriteAct::Err(code) => {
                self.record(&mut g, Call::Write(buf.len(), 0));
                return Err(errno(code));
            }
        };
        let Some(name) = g.current.clone() else {
            return Err(errno(libc::EBADF));
        };
        if let Some(f) = g.files.get_mut(&name) {
            f.data.extend_from_slice(&buf[..take]);
        }
        self.record(&mut g, Call::Write(buf.len(), take));
        Self::maybe_crash(&mut g, "write");
        Ok(take)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        let mut g = self.lock();
        self.record(&mut g, Call::SyncData);
        if g.crashed {
            return Err(errno(libc::EIO));
        }
        let act = g.syncs.pop_front().unwrap_or(SyncAct::Ok);
        let result = match act {
            SyncAct::Ok => Ok(()),
            SyncAct::Err(code) => Err(errno(code)),
            SyncAct::Block => {
                let how = self.wait_release(g);
                g = self.lock();
                match how {
                    Release::Ok => Ok(()),
                    Release::Err(code) => Err(errno(code)),
                }
            }
        };
        if result.is_ok() {
            if let Some(name) = g.current.clone() {
                if let Some(f) = g.files.get_mut(&name) {
                    f.synced = f.data.len();
                }
            }
            Self::maybe_crash(&mut g, "sync_data");
        }
        result
    }

    fn close_segment(&mut self) {
        let mut g = self.lock();
        self.record(&mut g, Call::Close);
        g.current = None;
    }

    fn free_space(&mut self) -> io::Result<u64> {
        let mut g = self.lock();
        self.record(&mut g, Call::FreeSpace);
        Ok(g.free)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durability_model_and_call_log() {
        let mut fs = MemFs::new();
        fs.create_segment("audit.a.00000000000000000001.jsonl")
            .unwrap();
        assert_eq!(fs.write(b"{\"x\":1}\n").unwrap(), 8);
        assert!(fs.crash_image().is_empty(), "name not durable yet");
        fs.sync_dir().unwrap();
        assert_eq!(
            fs.crash_image().values().next().map(Vec::len),
            Some(0),
            "name durable, bytes not"
        );
        fs.sync_data().unwrap();
        assert_eq!(fs.crash_image().values().next().map(Vec::len), Some(8));
        assert_eq!(fs.count("write"), 1);
        assert_eq!(fs.count("sync_data"), 1);
        let stamps: Vec<u64> = fs.log().iter().map(|(s, _)| *s).collect();
        assert!(stamps.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn short_and_failed_writes() {
        let mut fs = MemFs::new();
        fs.create_segment("audit.a.00000000000000000001.jsonl")
            .unwrap();
        fs.script_write([WriteAct::Short(3), WriteAct::Err(libc::ENOSPC)]);
        assert_eq!(fs.write(b"abcdef").unwrap(), 3);
        assert_eq!(
            fs.write(b"def").unwrap_err().raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert_eq!(fs.files().values().next().unwrap(), b"abc");
    }

    #[test]
    fn exclusive_create_and_crash_point() {
        let mut fs = MemFs::new();
        fs.create_segment("audit.a.1").unwrap();
        assert_eq!(
            fs.create_segment("audit.a.1").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut fs = MemFs::new();
        fs.crash_after("create", 1);
        fs.create_segment("audit.a.1").unwrap();
        assert!(fs.crashed());
        assert!(fs.create_segment("audit.a.2").is_err());
        assert!(fs.write(b"x").is_err());
        assert!(fs.sync_data().is_err());
    }

    #[test]
    fn a_blocked_sync_waits_for_the_release() {
        let mut fs = MemFs::new();
        fs.create_segment("audit.a.1").unwrap();
        fs.write(b"x\n").unwrap();
        fs.script_sync([SyncAct::Block]);
        let mut worker = fs.clone();
        let t = std::thread::spawn(move || worker.sync_data());
        while fs.blocked() == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs.release(Release::Err(libc::EIO));
        assert!(t.join().unwrap().is_err());
    }

    #[test]
    fn restart_files_are_visible_to_the_scan() {
        let mut files = BTreeMap::new();
        files.insert(
            "audit.a.00000000000000000001.jsonl".to_string(),
            b"{\"a\":1}\n{\"b\"".to_vec(),
        );
        files.insert("notes.txt".to_string(), vec![0; 100]);
        let mut fs = MemFs::with_files(files);
        assert_eq!(fs.used_bytes().unwrap(), 12);
        assert_eq!(fs.prev_tail().unwrap(), PrevTail::Torn);
        assert_eq!(MemFs::new().prev_tail().unwrap(), PrevTail::None);
    }
}
