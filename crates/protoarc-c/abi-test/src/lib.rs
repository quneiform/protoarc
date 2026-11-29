//! Binds the strict C11 programs in `c/a3_fork.c` (A3), `c/collections.c` (core/E5.1.2,
//! list collections) and `c/plain_hash.c` (core/E5.1.1, a PLAIN_HASH tree), which use only
//! `protoarc_c.h`.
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

    /// Runs the list collection program over `blocks` (as for `protoarc_a3_run`).
    /// `expected_hashes` holds the six 32-byte hashes in the order `c/collections.c` names.
    /// Returns 0 on success, otherwise the failing line, with a message in `report`.
    #[allow(clippy::too_many_arguments)]
    pub fn protoarc_collections_run(
        blocks: *const u8,
        blocks_len: usize,
        root: *const u8,
        expected_hashes: *const u8,
        expected_hashes_len: usize,
        expected_diff: *const u8,
        expected_diff_len: usize,
        new_root_out: *mut u8,
        report: *mut c_char,
        report_cap: usize,
    ) -> i32;

    /// Runs the PLAIN_HASH program over `blocks` (as for `protoarc_a3_run`).
    /// `expected_hashes` holds the two 32-byte hashes in the order `c/plain_hash.c` names.
    /// Returns 0 on success, otherwise the failing line, with a message in `report`.
    #[allow(clippy::too_many_arguments)]
    pub fn protoarc_plain_hash_run(
        blocks: *const u8,
        blocks_len: usize,
        root: *const u8,
        expected_hashes: *const u8,
        expected_hashes_len: usize,
        new_root_out: *mut u8,
        report: *mut c_char,
        report_cap: usize,
    ) -> i32;
}
