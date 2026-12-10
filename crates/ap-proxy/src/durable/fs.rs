//! The secure file backend and the startup checks (design 4.1, 4.2, 4.8).
//!
//! The directory is opened by walking its components from `/` with `openat(O_DIRECTORY |
//! O_NOFOLLOW)`, so a symlink in any component fails. Every later operation goes through the
//! directory descriptor with `openat` and `fstatat`, never a path string. The directory's own mode
//! and owner are not checked (an `emptyDir` is 0777 or group-writable with setgid); the protection
//! is the check of each segment file the proxy creates.
//!
//! Errors carry fixed phrases. They never hold a path or the text of an `io::Error`.

use std::ffi::CString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use super::backend::{classify_tail, is_segment_name, PrevTail, SinkBackend};

/// A filesystem the design does not accept as a durable sink (4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsRefusal {
    Tmpfs,
    Ramfs,
    Nfs,
    Cifs,
    Smb2,
    Fuse,
    Overlayfs,
    /// Any other type: the allow-list is ext4 and XFS.
    Unsupported,
}

impl FsRefusal {
    fn phrase(self) -> &'static str {
        match self {
            FsRefusal::Tmpfs => "the audit directory is on tmpfs",
            FsRefusal::Ramfs => "the audit directory is on ramfs",
            FsRefusal::Nfs => "the audit directory is on NFS",
            FsRefusal::Cifs => "the audit directory is on CIFS",
            FsRefusal::Smb2 => "the audit directory is on SMB",
            FsRefusal::Fuse => "the audit directory is on FUSE",
            FsRefusal::Overlayfs => "the audit directory is on overlayfs",
            FsRefusal::Unsupported => "the audit directory is on an unsupported filesystem type",
        }
    }
}

const EXT4_SUPER_MAGIC: u64 = 0xEF53;
const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const RAMFS_MAGIC: u64 = 0x8584_58f6;
const NFS_SUPER_MAGIC: u64 = 0x6969;
const CIFS_MAGIC_NUMBER: u64 = 0xFF53_4D42;
const SMB2_MAGIC_NUMBER: u64 = 0xFE53_4D42;
const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;

/// The allow-list of 4.1 as a pure function of the `f_type` of `fstatfs`: ext4 (the magic ext2 and
/// ext3 share) and XFS are accepted, the named types are refused with their own phrase, and any
/// other type is refused as unsupported.
pub fn check_fs_type(magic: u64) -> Result<(), FsRefusal> {
    match magic & 0xFFFF_FFFF {
        EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC => Ok(()),
        TMPFS_MAGIC => Err(FsRefusal::Tmpfs),
        RAMFS_MAGIC => Err(FsRefusal::Ramfs),
        NFS_SUPER_MAGIC => Err(FsRefusal::Nfs),
        CIFS_MAGIC_NUMBER => Err(FsRefusal::Cifs),
        SMB2_MAGIC_NUMBER => Err(FsRefusal::Smb2),
        FUSE_SUPER_MAGIC => Err(FsRefusal::Fuse),
        OVERLAYFS_SUPER_MAGIC => Err(FsRefusal::Overlayfs),
        _ => Err(FsRefusal::Unsupported),
    }
}

/// Which check of a freshly created segment failed (4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentCheck {
    NotRegular,
    Owner,
    Group,
    Mode,
    Links,
}

impl fmt::Display for SegmentCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SegmentCheck::NotRegular => "the audit segment is not a regular file",
            SegmentCheck::Owner => "the audit segment has the wrong owner",
            SegmentCheck::Group => "the audit segment has the wrong group",
            SegmentCheck::Mode => "the audit segment has group or other access",
            SegmentCheck::Links => "the audit segment has more than one link",
        })
    }
}

impl std::error::Error for SegmentCheck {}

/// The fields of `fstat` the segment check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegStat {
    pub is_regular: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub nlink: u64,
}

/// The checks of 4.2 on the descriptor of a segment the proxy just created: a regular file, owned
/// by the proxy's euid, with a group equal to its egid or to the directory's group, no group or
/// other bits, one link.
pub fn check_segment_stat(
    st: &SegStat,
    euid: u32,
    egid: u32,
    dir_gid: u32,
) -> Result<(), SegmentCheck> {
    if !st.is_regular {
        return Err(SegmentCheck::NotRegular);
    }
    if st.uid != euid {
        return Err(SegmentCheck::Owner);
    }
    if st.gid != egid && st.gid != dir_gid {
        return Err(SegmentCheck::Group);
    }
    if st.mode & 0o077 != 0 {
        return Err(SegmentCheck::Mode);
    }
    if st.nlink != 1 {
        return Err(SegmentCheck::Links);
    }
    Ok(())
}

/// Why the durable sink could not start (4.8). `Display` is a fixed phrase per variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupError {
    /// Durable audit needs Linux (4.1); other targets only run it with `audit-failpoints`.
    UnsupportedPlatform,
    DirNotDirectory,
    SymlinkInPath,
    DirOpen(io::ErrorKind),
    DirCreate(io::ErrorKind),
    Locked,
    Filesystem(FsRefusal),
    FilesystemQuery(io::ErrorKind),
    /// The proxy's UID equals the agent's declared UID.
    UidEqualsAgent,
    SegmentExists,
    SegmentCreate(io::ErrorKind),
    Segment(SegmentCheck),
    DirSync(io::ErrorKind),
    Scan(io::ErrorKind),
    QuotaReached,
    FirstRecord,
    Spawn,
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartupError::UnsupportedPlatform => f.write_str("durable audit needs a Linux build"),
            StartupError::DirNotDirectory => f.write_str("the audit directory is not a directory"),
            StartupError::SymlinkInPath => {
                f.write_str("a component of the audit directory path is a symlink")
            }
            StartupError::DirOpen(k) => {
                write!(f, "cannot open the audit directory ({k})")
            }
            StartupError::DirCreate(k) => {
                write!(f, "cannot create the audit directory ({k})")
            }
            StartupError::Locked => f.write_str("the audit directory is locked by another process"),
            StartupError::Filesystem(r) => f.write_str(r.phrase()),
            StartupError::FilesystemQuery(k) => {
                write!(
                    f,
                    "cannot read the filesystem type of the audit directory ({k})"
                )
            }
            StartupError::UidEqualsAgent => f.write_str("the proxy runs as the declared agent UID"),
            StartupError::SegmentExists => f.write_str("the first audit segment already exists"),
            StartupError::SegmentCreate(k) => {
                write!(f, "cannot create the first audit segment ({k})")
            }
            StartupError::Segment(c) => write!(f, "{c}"),
            StartupError::DirSync(k) => {
                write!(f, "cannot sync the audit directory ({k})")
            }
            StartupError::Scan(k) => {
                write!(f, "cannot scan the audit directory ({k})")
            }
            StartupError::QuotaReached => {
                f.write_str("the audit directory already holds max_total_bytes or more")
            }
            StartupError::FirstRecord => f.write_str("cannot write the first audit record"),
            StartupError::Spawn => f.write_str("cannot start the audit writer"),
        }
    }
}

impl std::error::Error for StartupError {}

/// Refuse to start when the proxy's UID is the agent's (4.2, 4.8). `declared` is the agent UID
/// where the profile declares it, `None` where it does not (a deployment precondition then).
pub fn check_uid_separation(euid: u32, declared: Option<u32>) -> Result<(), StartupError> {
    match declared {
        Some(agent) if agent == euid => Err(StartupError::UidEqualsAgent),
        _ => Ok(()),
    }
}

/// Whether the filesystem-type check runs. The test-only `audit-failpoints` feature turns it off
/// (4.1), so the writer can be tested on tmpfs and on non-Linux hosts.
pub const fn fs_check_enabled() -> bool {
    !cfg!(feature = "audit-failpoints")
}

/// A check failure inside `io::Error`, so the trait's `io::Result` can carry it to the startup code.
#[derive(Debug)]
pub struct CheckFailed(pub SegmentCheck);

impl fmt::Display for CheckFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for CheckFailed {}

/// The `SegmentCheck` an error from `create_segment` carries, if any.
pub fn segment_check_of(e: &io::Error) -> Option<SegmentCheck> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<CheckFailed>())
        .map(|c| c.0)
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn component(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn openat_dir(parent: RawFd, name: &CString) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid NUL-terminated string and `parent` is an open descriptor.
    let fd = cvt(unsafe { libc::openat(parent, name.as_ptr(), flags) })?;
    // SAFETY: `fd` was just returned by `openat` and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// True when `name` under `parent` is a symlink.
/// `mode_t` is `u16` on macOS and `u32` on Linux; this widens it without a cast lint on either.
#[allow(clippy::unnecessary_cast)]
fn mode_u32(m: libc::mode_t) -> u32 {
    m as u32
}

fn file_type_is(st: &libc::stat, kind: libc::mode_t) -> bool {
    mode_u32(st.st_mode) & mode_u32(libc::S_IFMT) == mode_u32(kind)
}

fn is_symlink_at(parent: RawFd, name: &CString) -> bool {
    // SAFETY: a zeroed `stat` is a valid output buffer for `fstatat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: pointers are valid for the call.
    let r = unsafe { libc::fstatat(parent, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    r == 0 && file_type_is(&st, libc::S_IFLNK)
}

fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: a zeroed `stat` is a valid output buffer for `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is valid for writes.
    cvt(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn file_from(fd: OwnedFd) -> File {
    File::from(fd)
}

/// The real backend: segments in one directory, written through the directory descriptor.
pub struct FsBackend {
    dir: File,
    current: Option<File>,
    euid: u32,
    egid: u32,
    dir_gid: u32,
}

impl FsBackend {
    /// Open (and, for a missing last component, create with mode 0700) the directory, lock it and
    /// check its filesystem. `dir` must be absolute; the config validation guarantees it.
    pub fn open(dir: &str) -> Result<FsBackend, StartupError> {
        if fs_check_enabled() && !cfg!(target_os = "linux") {
            return Err(StartupError::UnsupportedPlatform);
        }
        let fd = walk(dir)?;
        let dir = file_from(fd);
        // SAFETY: `flock` on an open descriptor.
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::WouldBlock {
                StartupError::Locked
            } else {
                StartupError::DirOpen(e.kind())
            });
        }
        if fs_check_enabled() {
            check_dir_fs(dir.as_raw_fd())?;
        }
        let st = fstat_fd(dir.as_raw_fd()).map_err(|e| StartupError::DirOpen(e.kind()))?;
        // SAFETY: plain getters.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Ok(FsBackend {
            dir,
            current: None,
            euid,
            egid,
            dir_gid: st.st_gid,
        })
    }

    /// The names of the `audit.*` entries, through a duplicate of the directory descriptor.
    fn entries(&self) -> io::Result<Vec<String>> {
        // SAFETY: `dup` of an open descriptor; `fdopendir` takes ownership of the duplicate.
        let dup = cvt(unsafe { libc::dup(self.dir.as_raw_fd()) })?;
        let dp = unsafe { libc::fdopendir(dup) };
        if dp.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so the duplicate is still ours.
            unsafe { libc::close(dup) };
            return Err(e);
        }
        // SAFETY: `dp` is a valid directory stream until `closedir`.
        unsafe { libc::rewinddir(dp) };
        let res = drain_entries(|| {
            clear_errno();
            // SAFETY: `dp` is valid; the single writer thread is the only caller of readdir.
            let ent = unsafe { libc::readdir(dp) };
            if ent.is_null() {
                // NULL is end of stream only when errno stayed clear; otherwise the scan was cut.
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(0) | None => Ok(None),
                    Some(_) => Err(e),
                };
            }
            // SAFETY: `d_name` is a NUL-terminated array in the returned entry.
            let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            Ok(Some(name.to_str().ok().map(str::to_string)))
        });
        // SAFETY: closes the stream and the duplicate.
        unsafe { libc::closedir(dp) };
        res
    }

    fn stat_at(&self, name: &str) -> io::Result<libc::stat> {
        let c = component(name)?;
        // SAFETY: a zeroed `stat` is a valid output buffer.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointers; the directory descriptor is open.
        cvt(unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        Ok(st)
    }
}

/// Collect the segment names from a directory stream. A read error ends the scan with that error:
/// a truncated listing must never look like a complete one (it would undercount the quota and
/// pick the wrong previous segment).
fn drain_entries<F>(mut next: F) -> io::Result<Vec<String>>
where
    F: FnMut() -> io::Result<Option<Option<String>>>,
{
    let mut names = Vec::new();
    while let Some(ent) = next()? {
        if let Some(s) = ent {
            if is_segment_name(&s) {
                names.push(s);
            }
        }
    }
    Ok(names)
}

fn clear_errno() {
    // SAFETY: the errno location is thread-local and always valid.
    unsafe {
        #[cfg(target_os = "linux")]
        {
            *libc::__errno_location() = 0;
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            *libc::__error() = 0;
        }
    }
}

/// Walk `path` from `/`, creating a missing last component.
fn walk(path: &str) -> Result<OwnedFd, StartupError> {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let root = component("/").map_err(|e| StartupError::DirOpen(e.kind()))?;
    // SAFETY: `root` is a valid C string.
    let rfd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    let rfd = cvt(rfd).map_err(|e| StartupError::DirOpen(e.kind()))?;
    // SAFETY: just opened, owned here.
    let mut cur = unsafe { OwnedFd::from_raw_fd(rfd) };
    for (i, c) in comps.iter().enumerate() {
        let last = i + 1 == comps.len();
        let name = component(c).map_err(|e| StartupError::DirOpen(e.kind()))?;
        let next = match openat_dir(cur.as_raw_fd(), &name) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound && last => {
                // SAFETY: valid descriptor and C string.
                let r = unsafe { libc::mkdirat(cur.as_raw_fd(), name.as_ptr(), 0o700) };
                if let Err(e) = cvt(r) {
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(StartupError::DirCreate(e.kind()));
                    }
                }
                // The new entry must survive a crash too.
                let parent = cur
                    .try_clone()
                    .map_err(|e| StartupError::DirSync(e.kind()))?;
                File::from(parent)
                    .sync_all()
                    .map_err(|e| StartupError::DirSync(e.kind()))?;
                openat_dir(cur.as_raw_fd(), &name).map_err(|e| StartupError::DirOpen(e.kind()))?
            }
            Err(e) => {
                let raw = e.raw_os_error();
                if raw == Some(libc::ELOOP) || raw == Some(libc::ENOTDIR) {
                    return Err(if is_symlink_at(cur.as_raw_fd(), &name) {
                        StartupError::SymlinkInPath
                    } else {
                        StartupError::DirNotDirectory
                    });
                }
                return Err(StartupError::DirOpen(e.kind()));
            }
        };
        cur = next;
    }
    Ok(cur)
}

#[cfg(target_os = "linux")]
fn check_dir_fs(fd: RawFd) -> Result<(), StartupError> {
    // SAFETY: a zeroed `statfs` is a valid output buffer.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `sf` is valid for writes.
    cvt(unsafe { libc::fstatfs(fd, &mut sf) })
        .map_err(|e| StartupError::FilesystemQuery(e.kind()))?;
    check_fs_type(sf.f_type as u64).map_err(StartupError::Filesystem)
}

#[cfg(not(target_os = "linux"))]
fn check_dir_fs(_fd: RawFd) -> Result<(), StartupError> {
    Err(StartupError::UnsupportedPlatform)
}

/// The `f_type` of the filesystem under `dir` (Linux), for tests that pick a host directory.
#[cfg(target_os = "linux")]
pub fn fs_magic_of(dir: &str) -> io::Result<u64> {
    let c = component(dir)?;
    // SAFETY: zeroed output buffer, valid C string.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::statfs(c.as_ptr(), &mut sf) })?;
    Ok(sf.f_type as u64 & 0xFFFF_FFFF)
}

impl SinkBackend for FsBackend {
    fn used_bytes(&mut self) -> io::Result<u64> {
        let mut total = 0u64;
        for name in self.entries()? {
            let st = self.stat_at(&name)?;
            if file_type_is(&st, libc::S_IFREG) {
                total = total.saturating_add(st.st_size as u64);
            }
        }
        Ok(total)
    }

    fn prev_tail(&mut self) -> io::Result<PrevTail> {
        let mut newest: Option<((i64, i64), String)> = None;
        for name in self.entries()? {
            let st = self.stat_at(&name)?;
            if !file_type_is(&st, libc::S_IFREG) {
                continue;
            }
            #[allow(clippy::unnecessary_cast)]
            let key = (st.st_mtime as i64, st.st_mtime_nsec as i64);
            let better = match &newest {
                None => true,
                Some((k, n)) => (key, &name) > (*k, n),
            };
            if better {
                newest = Some((key, name));
            }
        }
        let Some((_, name)) = newest else {
            return Ok(PrevTail::None);
        };
        let c = component(&name)?;
        // SAFETY: valid descriptor and C string. Read-only: an old segment is never written.
        let fd = cvt(unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        // SAFETY: just opened, owned here.
        let mut f = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        const WINDOW: u64 = 64 * 1024;
        let len = f.metadata()?.len();
        let from = len.saturating_sub(WINDOW);
        f.seek(SeekFrom::Start(from))?;
        let mut buf = Vec::new();
        f.take(WINDOW).read_to_end(&mut buf)?;
        // A window that starts inside a line cannot be judged by its first partial line.
        Ok(classify_tail(&buf))
    }

    fn create_segment(&mut self, name: &str) -> io::Result<()> {
        self.current = None;
        if !is_segment_name(name) || name.contains('/') {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let c = component(name)?;
        let flags = libc::O_WRONLY
            | libc::O_APPEND
            | libc::O_CREAT
            | libc::O_EXCL
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC;
        // SAFETY: valid descriptor and C string; mode 0600 applies because O_EXCL makes the file new.
        let fd = cvt(unsafe { libc::openat(self.dir.as_raw_fd(), c.as_ptr(), flags, 0o600_u32) })?;
        // SAFETY: just opened, owned here.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let st = fstat_fd(file.as_raw_fd())?;
        let seg = SegStat {
            is_regular: file_type_is(&st, libc::S_IFREG),
            uid: st.st_uid,
            gid: st.st_gid,
            mode: mode_u32(st.st_mode) & 0o7777,
            nlink: st.st_nlink as u64,
        };
        check_segment_stat(&seg, self.euid, self.egid, self.dir_gid)
            .map_err(|c| io::Error::new(io::ErrorKind::InvalidData, CheckFailed(c)))?;
        self.current = Some(file);
        Ok(())
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        self.dir.sync_all()
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.current.as_mut() {
            Some(f) => f.write(buf),
            None => Err(io::Error::from(io::ErrorKind::NotConnected)),
        }
    }

    fn sync_data(&mut self) -> io::Result<()> {
        match self.current.as_ref() {
            Some(f) => f.sync_data(),
            None => Err(io::Error::from(io::ErrorKind::NotConnected)),
        }
    }

    fn close_segment(&mut self) {
        self.current = None;
    }

    fn free_space(&mut self) -> io::Result<u64> {
        // SAFETY: zeroed output buffer; open descriptor.
        let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
        cvt(unsafe { libc::fstatvfs(self.dir.as_raw_fd(), &mut sv) })?;
        #[allow(clippy::unnecessary_cast)]
        Ok((sv.f_bavail as u64).saturating_mul(sv.f_frsize as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[allow(dead_code)]
    const SEG: &str = "audit.00112233445566ff.00000000000000000001.jsonl";

    struct Tmp(PathBuf);

    #[allow(dead_code)]
    impl Tmp {
        fn new() -> Tmp {
            static N: AtomicU64 = AtomicU64::new(0);
            let base = std::env::var_os("AP_TEST_SCRATCH")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let p = base.join(format!(
                "ap-durable-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&p).unwrap();
            // Canonical: the walk refuses a symlink in any component (macOS /var is one).
            Tmp(p.canonicalize().unwrap())
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn s(&self, rel: &str) -> String {
            self.0.join(rel).to_str().unwrap().to_string()
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // ---- pure checks, no feature and every host

    #[test]
    fn fs_type_allow_list() {
        assert_eq!(check_fs_type(0xEF53), Ok(()));
        assert_eq!(check_fs_type(0x5846_5342), Ok(()));
        for (m, r) in [
            (0x0102_1994, FsRefusal::Tmpfs),
            (0x8584_58f6, FsRefusal::Ramfs),
            (0x6969, FsRefusal::Nfs),
            (0xFF53_4D42, FsRefusal::Cifs),
            (0xFE53_4D42, FsRefusal::Smb2),
            (0x6573_5546, FsRefusal::Fuse),
            (0x794c_7630, FsRefusal::Overlayfs),
            (0x9123_683E, FsRefusal::Unsupported),
            (0, FsRefusal::Unsupported),
        ] {
            assert_eq!(check_fs_type(m), Err(r), "{m:#x}");
        }
        // A signed 32-bit `f_type` sign-extends: only the low 32 bits count.
        assert_eq!(check_fs_type(0xFFFF_FFFF_FF53_4D42), Err(FsRefusal::Cifs));
    }

    #[test]
    fn segment_stat_checks() {
        let ok = SegStat {
            is_regular: true,
            uid: 10,
            gid: 20,
            mode: 0o600,
            nlink: 1,
        };
        assert_eq!(check_segment_stat(&ok, 10, 20, 99), Ok(()));
        // The directory's group is accepted too (fsGroup).
        assert_eq!(check_segment_stat(&ok, 10, 5, 20), Ok(()));
        let bad = |f: fn(&mut SegStat)| {
            let mut s = ok;
            f(&mut s);
            check_segment_stat(&s, 10, 20, 99)
        };
        assert_eq!(bad(|s| s.is_regular = false), Err(SegmentCheck::NotRegular));
        assert_eq!(bad(|s| s.uid = 11), Err(SegmentCheck::Owner));
        assert_eq!(bad(|s| s.gid = 7), Err(SegmentCheck::Group));
        assert_eq!(bad(|s| s.mode = 0o640), Err(SegmentCheck::Mode));
        assert_eq!(bad(|s| s.mode = 0o602), Err(SegmentCheck::Mode));
        assert_eq!(bad(|s| s.nlink = 2), Err(SegmentCheck::Links));
        assert_eq!(bad(|s| s.nlink = 0), Err(SegmentCheck::Links));
    }

    #[test]
    fn uid_separation() {
        assert_eq!(check_uid_separation(1000, None), Ok(()));
        assert_eq!(check_uid_separation(1000, Some(1001)), Ok(()));
        assert_eq!(
            check_uid_separation(1000, Some(1000)),
            Err(StartupError::UidEqualsAgent)
        );
    }

    #[test]
    fn startup_errors_are_fixed_phrases_without_paths() {
        let all = [
            StartupError::UnsupportedPlatform,
            StartupError::DirNotDirectory,
            StartupError::SymlinkInPath,
            StartupError::DirOpen(io::ErrorKind::NotFound),
            StartupError::DirCreate(io::ErrorKind::PermissionDenied),
            StartupError::Locked,
            StartupError::Filesystem(FsRefusal::Tmpfs),
            StartupError::Filesystem(FsRefusal::Unsupported),
            StartupError::FilesystemQuery(io::ErrorKind::Other),
            StartupError::UidEqualsAgent,
            StartupError::SegmentExists,
            StartupError::SegmentCreate(io::ErrorKind::Other),
            StartupError::Segment(SegmentCheck::Owner),
            StartupError::DirSync(io::ErrorKind::Other),
            StartupError::Scan(io::ErrorKind::Other),
            StartupError::QuotaReached,
            StartupError::FirstRecord,
            StartupError::Spawn,
        ];
        for e in all {
            let m = e.to_string();
            assert!(!m.contains('/') && !m.contains("os error"), "{m}");
            assert!(!m.is_empty());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    #[cfg(not(feature = "audit-failpoints"))]
    fn a_non_linux_build_refuses_without_the_failpoints_feature() {
        let t = Tmp::new();
        assert_eq!(
            FsBackend::open(&t.s("a")).err(),
            Some(StartupError::UnsupportedPlatform)
        );
    }

    // ---- real directories: the filesystem check is off (failpoints feature)

    #[cfg(feature = "audit-failpoints")]
    mod real {
        use super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn open(t: &Tmp, rel: &str) -> Result<FsBackend, StartupError> {
            FsBackend::open(&t.s(rel))
        }

        #[test]
        fn a_missing_last_component_is_created_0700() {
            let t = Tmp::new();
            let _b = open(&t, "audit").unwrap();
            let mode = std::fs::metadata(t.path().join("audit"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o077, 0, "group/other bits on a created directory");
            assert_eq!(
                open(&t, "x/y/audit").err(),
                Some(StartupError::DirOpen(io::ErrorKind::NotFound))
            );
        }

        /// The real backend, the real `create_segment` and the real startup mapping: a segment
        /// whose owner or group differs from what the proxy expects ends the start with the
        /// segment error, before any record is written. (A real file made with mode 0600 and one
        /// link cannot fail the mode, type or link checks, which the stat unit test covers.)
        #[test]
        fn a_real_segment_with_the_wrong_owner_or_group_fails_the_start() {
            use crate::durable::{writer_tests, DurableSink};
            for (what, owner, group) in [("owner", true, false), ("group", false, true)] {
                let t = Tmp::new();
                let mut b = open(&t, "audit").unwrap();
                if owner {
                    b.euid = b.euid.wrapping_add(1);
                }
                if group {
                    b.egid = b.egid.wrapping_add(1);
                    b.dir_gid = b.dir_gid.wrapping_add(2);
                }
                let err =
                    DurableSink::start(Box::new(b), writer_tests::params(), writer_tests::quiet())
                        .err()
                        .unwrap_or_else(|| panic!("{what}: the start must be refused"));
                let want = if owner {
                    SegmentCheck::Owner
                } else {
                    SegmentCheck::Group
                };
                assert_eq!(err, StartupError::Segment(want), "{what}");
                // Nothing was written to the segment.
                for e in std::fs::read_dir(t.path().join("audit")).unwrap().flatten() {
                    assert_eq!(e.metadata().unwrap().len(), 0, "{what}: no record written");
                }
            }
        }

        #[test]
        fn dir_is_a_file_or_a_symlink() {
            let t = Tmp::new();
            std::fs::write(t.path().join("file"), b"x").unwrap();
            assert_eq!(open(&t, "file").err(), Some(StartupError::DirNotDirectory));
            assert_eq!(
                open(&t, "file/sub").err(),
                Some(StartupError::DirNotDirectory)
            );
            std::fs::create_dir(t.path().join("real")).unwrap();
            symlink(t.path().join("real"), t.path().join("link")).unwrap();
            assert_eq!(open(&t, "link").err(), Some(StartupError::SymlinkInPath));
            assert_eq!(
                open(&t, "link/sub").err(),
                Some(StartupError::SymlinkInPath)
            );
            // A dangling link at the last component is a symlink too, and nothing is created.
            symlink(t.path().join("nowhere"), t.path().join("dangling")).unwrap();
            assert_eq!(
                open(&t, "dangling").err(),
                Some(StartupError::SymlinkInPath)
            );
            assert!(!t.path().join("nowhere").exists());
        }

        #[test]
        fn a_second_open_of_the_same_directory_is_locked() {
            let t = Tmp::new();
            let _first = open(&t, "audit").unwrap();
            assert_eq!(open(&t, "audit").err(), Some(StartupError::Locked));
        }

        #[test]
        fn an_emptydir_layout_is_accepted() {
            // The kubelet creates the volume root 0777, or group-writable with setgid under fsGroup.
            for mode in [0o777, 0o2775] {
                let t = Tmp::new();
                let d = t.path().join("vol");
                std::fs::create_dir(&d).unwrap();
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
                let mut b = open(&t, "vol").unwrap();
                b.create_segment(SEG).unwrap();
                b.sync_dir().unwrap();
                let m = std::fs::metadata(d.join(SEG)).unwrap().permissions().mode();
                assert_eq!(m & 0o777, 0o600, "mode {mode:o}");
            }
        }

        #[test]
        fn segments_are_new_files_and_never_reused() {
            let t = Tmp::new();
            let mut b = open(&t, "audit").unwrap();
            b.create_segment(SEG).unwrap();
            assert_eq!(b.write(b"{\"a\":1}\n").unwrap(), 8);
            b.sync_data().unwrap();
            b.sync_dir().unwrap();
            // A second create of the same name is EEXIST and leaves the file as it was.
            let e = b.create_segment(SEG).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(
                std::fs::read(t.path().join("audit").join(SEG)).unwrap(),
                b"{\"a\":1}\n"
            );
        }

        #[test]
        fn a_planted_file_or_symlink_at_the_segment_name_is_refused() {
            let t = Tmp::new();
            let mut b = open(&t, "audit").unwrap();
            let dir = t.path().join("audit");
            std::fs::write(dir.join(SEG), b"planted").unwrap();
            assert_eq!(
                b.create_segment(SEG).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(std::fs::read(dir.join(SEG)).unwrap(), b"planted");
            let other = "audit.00112233445566ff.00000000000000000002.jsonl";
            symlink(t.path().join("elsewhere"), dir.join(other)).unwrap();
            assert_eq!(
                b.create_segment(other).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert!(!t.path().join("elsewhere").exists());
        }

        #[test]
        fn bad_segment_names_are_refused() {
            let t = Tmp::new();
            let mut b = open(&t, "audit").unwrap();
            for n in ["x.jsonl", "audit.a/b", "../audit.x", ""] {
                assert_eq!(
                    b.create_segment(n).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput,
                    "{n:?}"
                );
            }
        }

        #[test]
        fn a_mid_scan_read_error_is_an_error_not_a_short_listing() {
            let mut n = 0;
            let r = super::drain_entries(|| {
                n += 1;
                match n {
                    1 => Ok(Some(Some("audit.a.00000000000000000001.jsonl".to_string()))),
                    _ => Err(io::Error::from_raw_os_error(libc::EIO)),
                }
            });
            assert_eq!(r.unwrap_err().raw_os_error(), Some(libc::EIO));
            let mut n = 0;
            let ok = super::drain_entries(|| {
                n += 1;
                match n {
                    1 => Ok(Some(Some("audit.a.00000000000000000001.jsonl".to_string()))),
                    2 => Ok(Some(None)),
                    3 => Ok(Some(Some("unrelated".to_string()))),
                    _ => Ok(None),
                }
            })
            .unwrap();
            assert_eq!(ok.len(), 1);
        }

        #[test]
        fn scan_counts_only_audit_files_and_reports_the_tail() {
            let t = Tmp::new();
            let dir = t.path().join("audit");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(
                dir.join("audit.a.00000000000000000001.jsonl"),
                b"{\"a\":1}\n{\"b\"",
            )
            .unwrap();
            std::fs::write(dir.join("unrelated.txt"), vec![0u8; 500]).unwrap();
            let mut b = open(&t, "audit").unwrap();
            assert_eq!(b.used_bytes().unwrap(), 12);
            assert_eq!(b.prev_tail().unwrap(), PrevTail::Torn);
            assert!(b.free_space().unwrap() > 0);
            let t2 = Tmp::new();
            let mut fresh = open(&t2, "audit").unwrap();
            assert_eq!(fresh.used_bytes().unwrap(), 0);
            assert_eq!(fresh.prev_tail().unwrap(), PrevTail::None);
        }

        /// The whole stack on real files: a boot, a restart over the same directory, a planted
        /// torn tail, and the old file never written again.
        #[tokio::test]
        async fn real_files_one_segment_per_boot_and_a_torn_tail_is_reported() {
            use crate::durable::writer_tests::{hold_rec, params, quiet};
            use crate::durable::DurableSink;
            let t = Tmp::new();
            let dir = t.s("audit");
            let boot = |dir: &str| {
                let mut tries = 0;
                loop {
                    match FsBackend::open(dir) {
                        Ok(b) => break b,
                        // The previous writer thread still holds the lock for a moment.
                        Err(StartupError::Locked) if tries < 200 => {
                            tries += 1;
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(e) => panic!("open: {e}"),
                    }
                }
            };
            let s1 = DurableSink::start(Box::new(boot(&dir)), params(), quiet()).unwrap();
            assert_eq!(s1.append_gating(hold_rec("held")).await, Ok(2));
            assert!(s1.shutdown().await);
            let first: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            assert_eq!(first.len(), 1);
            let before = std::fs::read(&first[0]).unwrap();
            assert_eq!(before.iter().filter(|b| **b == b'\n').count(), 2);
            // A torn tail left by a killed boot.
            std::thread::sleep(std::time::Duration::from_millis(30));
            let torn = t
                .path()
                .join("audit")
                .join("audit.ffffffffffffffff.00000000000000000001.jsonl");
            std::fs::write(&torn, b"{\"v\":1,\"boot\":\"ffff").unwrap();
            let s2 = DurableSink::start(Box::new(boot(&dir)), params(), quiet()).unwrap();
            assert_eq!(s2.append_gating(hold_rec("held")).await, Ok(2));
            assert!(s2.shutdown().await);
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(names.len(), 3, "{names:?}");
            assert_eq!(
                std::fs::read(&first[0]).unwrap(),
                before,
                "old segment untouched"
            );
            let new = names
                .iter()
                .find(|n| n.contains(s2.boot()))
                .expect("new boot's segment");
            let text = std::fs::read_to_string(t.path().join("audit").join(new)).unwrap();
            let start: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap()).unwrap();
            assert_eq!(start["kind"], "start");
            assert_eq!(start["prev_tail"], "torn");
            let mode = std::fs::metadata(t.path().join("audit").join(new))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        #[test]
        fn the_newest_segment_decides_the_tail() {
            let t = Tmp::new();
            let dir = t.path().join("audit");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("audit.a.00000000000000000001.jsonl"), b"{\"b\"").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
            std::fs::write(
                dir.join("audit.b.00000000000000000001.jsonl"),
                b"{\"a\":1}\n",
            )
            .unwrap();
            let mut b = open(&t, "audit").unwrap();
            assert_eq!(b.prev_tail().unwrap(), PrevTail::Clean);
        }
    }

    // ---- the filesystem check on real hosts (Linux, no failpoints)

    #[cfg(all(target_os = "linux", not(feature = "audit-failpoints")))]
    mod linux_fs {
        use super::*;

        #[test]
        fn tmpfs_is_refused_when_the_host_has_one() {
            for d in ["/dev/shm", "/run/user"] {
                let Ok(m) = fs_magic_of(d) else { continue };
                if m != TMPFS_MAGIC {
                    continue;
                }
                let t = format!("{d}/ap-durable-tmpfs-{}", std::process::id());
                let r = FsBackend::open(&t);
                let _ = std::fs::remove_dir(&t);
                assert_eq!(r.err(), Some(StartupError::Filesystem(FsRefusal::Tmpfs)));
                return;
            }
            eprintln!("skipped: no writable tmpfs on this host");
        }

        #[test]
        fn a_real_ext4_or_xfs_scratch_is_accepted() {
            let t = Tmp::new();
            let m = fs_magic_of(t.path().to_str().unwrap()).unwrap();
            if check_fs_type(m).is_err() {
                eprintln!("skipped: scratch is on filesystem type {m:#x}, not ext4 or XFS");
                return;
            }
            let mut b = FsBackend::open(&t.s("audit")).unwrap();
            b.create_segment(SEG).unwrap();
            b.sync_dir().unwrap();
        }
    }
}
