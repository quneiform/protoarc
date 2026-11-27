//! Binds the strict C11 A3 program in `c/a3_fork.c`, which uses only `protoarc_c.h`.
//!
//! The C object is linked into this crate, and this crate depends on `protoarc-c`, so the
//! program's calls resolve against the real exported `protoarc_*` symbols.

use std::ffi::c_char;

// Keep the dependency linked: the C program calls into it.
pub use protoarc_c::PROTOARC_OK;

unsafe extern "C" {
    /// Runs the A3 program over `blocks` (repeated `[hash 32][len u64 LE][bytes]`).
    /// Returns 0 on success, otherwise the failing line, with a message in `report`.
    pub fn protoarc_a3_run(
        blocks: *const u8,
        blocks_len: usize,
        root: *const u8,
        expected_diff: *const u8,
        expected_diff_len: usize,
        new_root_out: *mut u8,
        report: *mut c_char,
        report_cap: usize,
    ) -> i32;
}
