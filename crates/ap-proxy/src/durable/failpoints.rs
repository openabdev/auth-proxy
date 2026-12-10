//! Named pause and kill points for the SIGKILL tests (design section 10, test 8).
//!
//! Compiled only with the test-only `audit-failpoints` feature, which is never part of a release
//! build. Without the feature `hit` is an empty function and the environment variable name below
//! is not in the binary. With it, `AP_AUDIT_FAILPOINT=<name>:kill` makes the process SIGKILL
//! itself the first time it passes the point `<name>`, and `<name>:pause` makes it block there
//! forever.

/// A point in the request path or the writer. The names are part of the test harness contract.
pub const BEFORE_D: &str = "before_d";
pub const D_WRITTEN_NOT_SYNCED: &str = "d_written_not_synced";
pub const D_DURABLE_BEFORE_A: &str = "d_durable_before_a";
pub const AFTER_A_BEFORE_O: &str = "after_a_before_o";

#[cfg(feature = "audit-failpoints")]
pub fn hit(name: &str) {
    let Ok(spec) = std::env::var("AP_AUDIT_FAILPOINT") else {
        return;
    };
    let Some((point, action)) = spec.split_once(':') else {
        return;
    };
    if point != name {
        return;
    }
    match action {
        "kill" => {
            // SAFETY: kill(2) on our own pid with a valid signal number.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            loop {
                std::thread::park();
            }
        }
        "pause" => loop {
            std::thread::park();
        },
        _ => {}
    }
}

#[cfg(not(feature = "audit-failpoints"))]
#[inline(always)]
pub fn hit(_name: &str) {}
