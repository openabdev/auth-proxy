//! Runs the SIGKILL driver of the durable audit (`tests/matrix/audit_kill.py`) against the built
//! binary (design `docs/design/durable-audit.md`, section 10, test 8).
//!
//! Build with both test features, then run:
//!   cargo test -p ap-proxy --features audit-failpoints,matrix-upstream --test audit_kill
//!
//! The driver kills the real binary at the failpoints of 7.1, reads the directory the way 7.2
//! says, and asserts the 7.1 conclusion. It proves ordering and the reader's logic, not
//! durability: SIGKILL leaves the page cache intact.
//!
//! Passes only when the driver exits 0, prints no FAIL row and reports every row as PASS.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Rows registered in `tests/matrix/audit_kill.py`.
const ROWS: usize = 6;

fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_auth-proxy"))
        .parent()
        .expect("binary directory")
        .to_path_buf()
}

fn tool_works(tool: &str, arg: &str) -> bool {
    Command::new(tool)
        .arg(arg)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn audit_kill() {
    if !tool_works("python3", "--version") || !tool_works("openssl", "version") {
        eprintln!("SKIP audit_kill: python3 or openssl is not on PATH");
        return;
    }
    let bins = bin_dir();
    assert!(
        bins.join("auth-proxy").exists(),
        "missing auth-proxy in {}; build it with --features audit-failpoints,matrix-upstream",
        bins.display()
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = Command::new("python3")
        .current_dir(&root)
        .arg("tests/matrix/audit_kill.py")
        .arg("--bin")
        .arg(&bins)
        .output()
        .expect("run the kill driver");
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "driver exited {}", out.status);
    assert!(
        !stdout.lines().any(|l| l.starts_with("FAIL")),
        "a row failed"
    );
    assert!(
        stdout.contains(&format!("summary: {ROWS} PASS of {ROWS} rows")),
        "not every row passed:\n{stdout}"
    );
}
