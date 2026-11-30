//! Durable, fail-closed audit for held writes (`docs/design/durable-audit.md`, stage 1).
//!
//! `backend` is the storage seam, `failpoints` the test-only kill and pause points, and `fault`
//! the in-memory backend that injects faults in tests.

pub mod backend;
pub mod failpoints;
pub mod fs;
pub mod record;

// A test fixture: not every knob is used by every test.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod fault;
