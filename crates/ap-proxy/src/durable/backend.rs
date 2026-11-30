//! The seam between the writer and the storage (design section 10, "Fault injection").
//!
//! The writer thread owns one `SinkBackend` and is the only caller. The real backend
//! (`durable::fs`) works on a directory descriptor; the test backend (`durable::fault`) keeps the
//! files in memory and injects errors, short writes, blocks and crashes, which a kernel fault
//! cannot produce on demand.

use std::io;

/// What the newest earlier segment looked like when this boot started (design 4.5). Informational:
/// readers order segments by `(boot, first_seq)`, not by this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrevTail {
    /// The last byte is a newline and the last line parses.
    Clean,
    /// It does not. The file stays as it is, as evidence.
    Torn,
    /// There is no earlier segment.
    None,
}

impl PrevTail {
    pub fn as_str(self) -> &'static str {
        match self {
            PrevTail::Clean => "clean",
            PrevTail::Torn => "torn",
            PrevTail::None => "none",
        }
    }
}

/// Classify the tail of an earlier segment. An empty file holds no torn line, so it is clean.
pub fn classify_tail(bytes: &[u8]) -> PrevTail {
    if bytes.is_empty() {
        return PrevTail::Clean;
    }
    if bytes.last() != Some(&b'\n') {
        return PrevTail::Torn;
    }
    let body = &bytes[..bytes.len() - 1];
    let start = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    match serde_json::from_slice::<serde_json::Value>(&body[start..]) {
        Ok(v) if v.is_object() => PrevTail::Clean,
        _ => PrevTail::Torn,
    }
}

/// The name of a segment: `audit.<boot>.<first_seq>.jsonl`, with the boot id as 16 hex characters
/// and the first sequence number zero padded to 20 digits so that names sort (design 4.5).
pub fn segment_name(boot: &str, first_seq: u64) -> String {
    format!("audit.{boot}.{first_seq:020}.jsonl")
}

/// True for the files the quota counts and the readers list.
pub fn is_segment_name(name: &str) -> bool {
    name.starts_with("audit.")
}

/// Storage operations of the writer, in the order the design uses them. Every method may block;
/// none is called from a request task.
pub trait SinkBackend: Send {
    /// Total size of every `audit.*` file in the directory, for the startup quota check.
    fn used_bytes(&mut self) -> io::Result<u64>;

    /// Read, never write, the newest earlier segment (by modification time, ties by name).
    fn prev_tail(&mut self) -> io::Result<PrevTail>;

    /// Create `name` with `O_EXCL`, check it, and make it the current segment. An existing file
    /// is `ErrorKind::AlreadyExists`. The previous segment, if any, is closed first.
    fn create_segment(&mut self, name: &str) -> io::Result<()>;

    /// Sync the directory so that the segment's name is durable.
    fn sync_dir(&mut self) -> io::Result<()>;

    /// One `write` call on the current segment. It may write fewer bytes than asked.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize>;

    /// `fdatasync` of the current segment.
    fn sync_data(&mut self) -> io::Result<()>;

    /// Close the current segment, if open. Never retries a sync.
    fn close_segment(&mut self);

    /// Free bytes on the filesystem. Informational: the quota is the running byte count, so a
    /// backend that reports space does not lift a quota latch (design 4A item 3).
    fn free_space(&mut self) -> io::Result<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_names_sort_by_first_seq() {
        let a = segment_name("00112233445566ff", 2);
        let b = segment_name("00112233445566ff", 10);
        assert_eq!(a, "audit.00112233445566ff.00000000000000000002.jsonl");
        assert!(a < b);
        assert!(is_segment_name(&a));
        assert!(!is_segment_name("other.jsonl"));
    }

    #[test]
    fn tail_classes() {
        assert_eq!(classify_tail(b""), PrevTail::Clean);
        assert_eq!(classify_tail(b"{\"a\":1}\n"), PrevTail::Clean);
        assert_eq!(classify_tail(b"{\"a\":1}\n{\"b\":2}\n"), PrevTail::Clean);
        assert_eq!(classify_tail(b"{\"a\":1}\n{\"b\":"), PrevTail::Torn);
        assert_eq!(classify_tail(b"{\"a\":1}"), PrevTail::Torn);
        assert_eq!(classify_tail(b"{\"a\":1}\n{\"b\":\n"), PrevTail::Torn);
        assert_eq!(classify_tail(b"[1]\n"), PrevTail::Torn);
        assert_eq!(PrevTail::None.as_str(), "none");
    }
}
