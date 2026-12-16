//! `protoarc-c`: the C interface declared in `include/protoarc_c.h`.
//!
//! Layer 1 opens a read-only [`ColdView`] over chunks a caller lends through a
//! `ProtoarcChunkReader`, reads values with zero copies, and records edits in a
//! [`ProtoDraft`] that yields canonical `FieldDiff` bytes. Layer 2 applies `FieldDiff` bytes
//! to a tree in a caller's `ProtoarcChunkStore` with [`ProtoArc::fork_with_store`].
//!
//! Every exported function runs its body under `catch_unwind`, so no panic unwinds into C;
//! a caught panic returns `PROTOARC_ERR_INTERNAL`. Ownership and lifetimes of every pointer
//! are stated in the header next to each declaration.

#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use protoarc_tree::{AlgorithmId, Subscript};
use protoarc_tree::{
    ArcError, BlockStore, Bytes, ChunkReader, ChunkTreeConfig, ColdView, DecodeOptions,
    DiffCodecError, FieldDiff, FieldPath, FieldValue, IndexRange, MapKey, PathStep, ProtoArc,
    ProtoDraft, ProtoNode, ReaderStore, RedactionMode, Scalar, Sha256Alg, StoreError,
    TREE_DESC_MAX_LEN, TreeDesc, TreeHash, ViewBytes, ViewError,
};

// ---- Status codes (mirrors protoarc_c.h) ---------------------------------------------------

pub const PROTOARC_C_ABI_VERSION: u32 = 2;

pub const PROTOARC_OK: i32 = 0;
pub const PROTOARC_ERR_INVALID_ARG: i32 = -1;
pub const PROTOARC_ERR_MISSING_CHUNK: i32 = -2;
pub const PROTOARC_ERR_CORRUPT: i32 = -3;
pub const PROTOARC_ERR_NOT_FOUND: i32 = -4;
pub const PROTOARC_ERR_WRONG_KIND: i32 = -5;
pub const PROTOARC_ERR_NOT_CONTIGUOUS: i32 = -6;
pub const PROTOARC_ERR_ALLOC: i32 = -7;
pub const PROTOARC_ERR_STORE: i32 = -8;
pub const PROTOARC_ERR_BAD_DIFF: i32 = -9;
pub const PROTOARC_ERR_BAD_DESC: i32 = -10;
pub const PROTOARC_ERR_EDIT_REFUSED: i32 = -11;
pub const PROTOARC_ERR_INEXACT_PATH: i32 = -12;
pub const PROTOARC_ERR_INTERNAL: i32 = -99;

pub const PROTOARC_SUB_NONE: u32 = 0;
pub const PROTOARC_SUB_INDEX: u32 = 1;
pub const PROTOARC_SUB_KEY_BOOL: u32 = 2;
pub const PROTOARC_SUB_KEY_INT: u32 = 3;
pub const PROTOARC_SUB_KEY_UINT: u32 = 4;
pub const PROTOARC_SUB_KEY_STRING: u32 = 5;
pub const PROTOARC_SUB_WILDCARD: u32 = 6;
pub const PROTOARC_SUB_RANGE: u32 = 7;

pub const PROTOARC_VALUE_BOOL: u32 = 1;
pub const PROTOARC_VALUE_INT32: u32 = 2;
pub const PROTOARC_VALUE_INT64: u32 = 3;
pub const PROTOARC_VALUE_UINT32: u32 = 4;
pub const PROTOARC_VALUE_UINT64: u32 = 5;
pub const PROTOARC_VALUE_FLOAT: u32 = 6;
pub const PROTOARC_VALUE_DOUBLE: u32 = 7;
pub const PROTOARC_VALUE_ENUM: u32 = 8;
pub const PROTOARC_VALUE_BYTES: u32 = 16;
pub const PROTOARC_VALUE_STRING: u32 = 17;

pub const PROTOARC_ALGORITHM_SHA256: u8 = 1;
/// Redaction mode `NONE` in a descriptor (core/E5.1.1).
pub const PROTOARC_REDACTION_NONE: u8 = 0;
/// Redaction mode `PLAIN_HASH` in a descriptor (core/E5.1.1).
pub const PROTOARC_REDACTION_PLAIN_HASH: u8 = 1;
pub const PROTOARC_DESC_MAX_LEN: usize = 56;
const _: () = assert!(TREE_DESC_MAX_LEN <= PROTOARC_DESC_MAX_LEN);
/// Format v3's list collection threshold and scalar chunk size, as `protoarc_c.h` names them.
pub const PROTOARC_LIST_THRESHOLD: u64 = 16;
pub const PROTOARC_LIST_CHUNK_SIZE: u64 = 16;
const _: () = assert!(PROTOARC_LIST_THRESHOLD == protoarc_tree::COLLECTION_THRESHOLD as u64);
const _: () = assert!(PROTOARC_LIST_CHUNK_SIZE == protoarc_tree::COLLECTION_CHUNK_SIZE as u64);

// ---- Shared types ----------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcSlice {
    pub ptr: *const u8,
    pub len: usize,
}

pub type ReadChunkFn = unsafe extern "C" fn(ctx: *mut c_void, hash: *const u8) -> ProtoarcSlice;
pub type PutChunkFn =
    unsafe extern "C" fn(ctx: *mut c_void, hash: *const u8, ptr: *const u8, len: usize) -> i32;
pub type AllocFn = unsafe extern "C" fn(ctx: *mut c_void, len: usize) -> *mut u8;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcChunkReader {
    pub ctx: *mut c_void,
    pub read_chunk: Option<ReadChunkFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcAllocator {
    pub ctx: *mut c_void,
    pub alloc: Option<AllocFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcPathStep {
    pub field_number: u32,
    pub subscript: u32,
    pub index: u64,
    pub key_int: i64,
    pub key_str: *const c_char,
    pub key_str_len: usize,
    pub range_start: i64,
    pub range_end: i64,
    pub range_has_start: u8,
    pub range_has_end: u8,
    pub range_inclusive: u8,
    pub reserved: [u8; 5],
}

// The ABI 2 layout of `ProtoarcPathStep`, asserted here and by `_Static_assert` in
// abi-test/c/a3_fork.c against protoarc_c.h: no implicit padding, 64 bytes on 64-bit targets.
const _: () = {
    use std::mem::{offset_of, size_of};
    let ptr = size_of::<usize>();
    assert!(offset_of!(ProtoarcPathStep, index) == 8);
    assert!(offset_of!(ProtoarcPathStep, key_int) == 16);
    assert!(offset_of!(ProtoarcPathStep, key_str) == 24);
    assert!(offset_of!(ProtoarcPathStep, key_str_len) == 24 + ptr);
    assert!(offset_of!(ProtoarcPathStep, range_start) == 24 + 2 * ptr);
    assert!(offset_of!(ProtoarcPathStep, range_end) == 32 + 2 * ptr);
    assert!(offset_of!(ProtoarcPathStep, range_has_start) == 40 + 2 * ptr);
    assert!(offset_of!(ProtoarcPathStep, range_has_end) == 41 + 2 * ptr);
    assert!(offset_of!(ProtoarcPathStep, range_inclusive) == 42 + 2 * ptr);
    assert!(offset_of!(ProtoarcPathStep, reserved) == 43 + 2 * ptr);
    assert!(size_of::<ProtoarcPathStep>() == 48 + 2 * ptr);
};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcPath {
    pub steps: *const ProtoarcPathStep,
    pub len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcValue {
    pub kind: u32,
    pub reserved: u32,
    pub i: i64,
    pub u: u64,
    pub f64: f64,
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProtoarcChunkStore {
    pub ctx: *mut c_void,
    pub read_chunk: Option<ReadChunkFn>,
    pub put_chunk: Option<PutChunkFn>,
    pub desc_ptr: *const u8,
    pub desc_len: usize,
}

// ---- Panic guard and error mapping ---------------------------------------------------------

type Status = Result<(), i32>;

/// Run `f`, turning a panic into `PROTOARC_ERR_INTERNAL` so nothing unwinds into C.
fn guard(f: impl FnOnce() -> Status) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => PROTOARC_OK,
        Ok(Err(code)) => code,
        Err(_) => PROTOARC_ERR_INTERNAL,
    }
}

/// How an `ArcError` reads depends on whether it came from a read or an edit.
#[derive(Clone, Copy)]
enum Op {
    Read,
    Edit,
}

fn arc_status(e: &ArcError, op: Op) -> i32 {
    match e {
        ArcError::EmptyPath => PROTOARC_ERR_INVALID_ARG,
        ArcError::MissingBlock(_) => PROTOARC_ERR_MISSING_CHUNK,
        ArcError::CorruptBlock { .. }
        | ArcError::DecodeBlock(_)
        | ArcError::MissingAlgorithmHash { .. }
        | ArcError::EmptyColdRef
        | ArcError::ConflictingColdHashes { .. } => PROTOARC_ERR_CORRUPT,
        ArcError::Store(_) => PROTOARC_ERR_STORE,
        // Stored blocks that fail to decode come back as `DecodeBlock`. A rule error is a
        // value the tree refuses: on an edit, the edit is refused; on a read, a stored value
        // breaks the rules.
        ArcError::Rule(_) => match op {
            Op::Read => PROTOARC_ERR_CORRUPT,
            Op::Edit => PROTOARC_ERR_EDIT_REFUSED,
        },
        ArcError::NotAMessage { .. }
        | ArcError::NotRepeated { .. }
        | ArcError::NotAMap { .. }
        | ArcError::IndexOutOfBounds { .. }
        | ArcError::MissingMapKey { .. }
        | ArcError::FieldNotFound { .. }
        | ArcError::ColdBytes(_) => match op {
            Op::Read => PROTOARC_ERR_WRONG_KIND,
            Op::Edit => PROTOARC_ERR_EDIT_REFUSED,
        },
        // Every view, draft and fork here decodes the cold messages it descends through, so
        // reaching an undecoded one is a protoarc bug.
        ArcError::ColdNode(_) => PROTOARC_ERR_INTERNAL,
        ArcError::InexactSubscript { .. } => PROTOARC_ERR_INEXACT_PATH,
        // core/E5.1.1: a block of another redaction mode than the descriptor names.
        ArcError::RedactionModeMismatch { .. } => PROTOARC_ERR_BAD_DESC,
        // A hidden value (a stub) read through a path, or a stub the mode cannot commit.
        ArcError::HiddenValue { .. }
        | ArcError::StubRefused { .. }
        | ArcError::UnsupportedInMode { .. } => match op {
            Op::Read => PROTOARC_ERR_WRONG_KIND,
            Op::Edit => PROTOARC_ERR_EDIT_REFUSED,
        },
        // `ArcError` is non-exhaustive: a variant added later reads as a protoarc bug until
        // this mapping names it.
        _ => PROTOARC_ERR_INTERNAL,
    }
}

/// The ABI this library implements; see the header.
#[unsafe(no_mangle)]
pub extern "C" fn protoarc_abi_version() -> u32 {
    PROTOARC_C_ABI_VERSION
}

fn view_status(e: &ViewError) -> i32 {
    match e {
        ViewError::MissingChunk(_) => PROTOARC_ERR_MISSING_CHUNK,
        ViewError::Corrupt { .. } | ViewError::Malformed(_) => PROTOARC_ERR_CORRUPT,
        ViewError::NotContiguous(_) => PROTOARC_ERR_NOT_CONTIGUOUS,
        ViewError::BadDesc(_) | ViewError::UnsupportedAlgorithm(_) => PROTOARC_ERR_BAD_DESC,
        ViewError::WrongKind { .. } => PROTOARC_ERR_WRONG_KIND,
        ViewError::Arc(a) => arc_status(a, Op::Read),
        _ => PROTOARC_ERR_INTERNAL,
    }
}

fn diff_status(e: &DiffCodecError) -> i32 {
    match e {
        DiffCodecError::Arc(a) => arc_status(a, Op::Edit),
        DiffCodecError::InexactSubscript { .. } => PROTOARC_ERR_INEXACT_PATH,
        _ => PROTOARC_ERR_BAD_DIFF,
    }
}

// ---- Argument conversion -------------------------------------------------------------------

/// # Safety
/// `ptr` must be NULL with `len == 0`, or point to `len` readable bytes for `'a`.
unsafe fn bytes_arg<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(PROTOARC_ERR_INVALID_ARG);
    }
    // SAFETY: non-null and `len` readable bytes, per what the caller guarantees.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// `hash` must be NULL or point to 32 readable bytes.
unsafe fn hash_arg(hash: *const u8) -> Result<TreeHash, i32> {
    if hash.is_null() {
        return Err(PROTOARC_ERR_INVALID_ARG);
    }
    let mut arr = [0u8; 32];
    // SAFETY: 32 readable bytes per what the caller guarantees; `arr` is a distinct local.
    unsafe { std::ptr::copy_nonoverlapping(hash, arr.as_mut_ptr(), 32) };
    Ok(TreeHash::sha256(arr))
}

/// # Safety
/// `path.steps` must point to `path.len` readable steps, each with a valid `key_str` range.
unsafe fn path_arg(path: ProtoarcPath) -> Result<FieldPath, i32> {
    if path.len == 0 || path.steps.is_null() {
        return Err(PROTOARC_ERR_INVALID_ARG);
    }
    // SAFETY: per what the caller guarantees.
    let raw = unsafe { std::slice::from_raw_parts(path.steps, path.len) };
    let mut steps = Vec::with_capacity(raw.len());
    for s in raw {
        if s.field_number == 0 {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        let subscript = match s.subscript {
            PROTOARC_SUB_NONE => None,
            PROTOARC_SUB_INDEX => Some(Subscript::Index(
                usize::try_from(s.index).map_err(|_| PROTOARC_ERR_INVALID_ARG)?,
            )),
            PROTOARC_SUB_KEY_BOOL => match s.index {
                0 => Some(Subscript::Key(MapKey::Bool(false))),
                1 => Some(Subscript::Key(MapKey::Bool(true))),
                _ => return Err(PROTOARC_ERR_INVALID_ARG),
            },
            PROTOARC_SUB_KEY_INT => Some(Subscript::Key(MapKey::Int(s.key_int))),
            PROTOARC_SUB_KEY_UINT => Some(Subscript::Key(MapKey::Uint(s.index))),
            PROTOARC_SUB_KEY_STRING => {
                // SAFETY: per what the caller guarantees.
                let b = unsafe { bytes_arg(s.key_str.cast(), s.key_str_len)? };
                let k = std::str::from_utf8(b).map_err(|_| PROTOARC_ERR_INVALID_ARG)?;
                Some(Subscript::Key(MapKey::String(k.to_owned())))
            }
            PROTOARC_SUB_WILDCARD => Some(Subscript::Wildcard),
            PROTOARC_SUB_RANGE => {
                let flag = |b: u8| match b {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(PROTOARC_ERR_INVALID_ARG),
                };
                Some(Subscript::Range(IndexRange {
                    start: flag(s.range_has_start)?.then_some(s.range_start),
                    end: flag(s.range_has_end)?.then_some(s.range_end),
                    inclusive: flag(s.range_inclusive)?,
                }))
            }
            _ => return Err(PROTOARC_ERR_INVALID_ARG),
        };
        // The range fields are written 0 on every other kind, as the header says.
        let range_fields_zero = s.range_start == 0
            && s.range_end == 0
            && s.range_has_start == 0
            && s.range_has_end == 0
            && s.range_inclusive == 0;
        if s.subscript != PROTOARC_SUB_RANGE && !range_fields_zero {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        if s.reserved != [0u8; 5] {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        steps.push(PathStep {
            field_number: s.field_number,
            subscript,
        });
    }
    Ok(FieldPath::new(steps))
}

/// # Safety
/// `value` must be NULL or point to a readable `ProtoarcValue` whose `ptr` range is valid.
unsafe fn value_arg(value: *const ProtoarcValue) -> Result<FieldValue, i32> {
    if value.is_null() {
        return Err(PROTOARC_ERR_INVALID_ARG);
    }
    // SAFETY: non-null and readable per what the caller guarantees.
    let v = unsafe { *value };
    let narrow_i32 = |i: i64| i32::try_from(i).map_err(|_| PROTOARC_ERR_INVALID_ARG);
    let narrow_u32 = |u: u64| u32::try_from(u).map_err(|_| PROTOARC_ERR_INVALID_ARG);
    Ok(match v.kind {
        PROTOARC_VALUE_BOOL => match v.u {
            0 => FieldValue::Scalar(Scalar::Bool(false)),
            1 => FieldValue::Scalar(Scalar::Bool(true)),
            _ => return Err(PROTOARC_ERR_INVALID_ARG),
        },
        PROTOARC_VALUE_INT32 => FieldValue::Scalar(Scalar::Int32(narrow_i32(v.i)?)),
        PROTOARC_VALUE_INT64 => FieldValue::Scalar(Scalar::Int64(v.i)),
        PROTOARC_VALUE_UINT32 => FieldValue::Scalar(Scalar::Uint32(narrow_u32(v.u)?)),
        PROTOARC_VALUE_UINT64 => FieldValue::Scalar(Scalar::Uint64(v.u)),
        PROTOARC_VALUE_FLOAT => FieldValue::Scalar(Scalar::Float(v.f64 as f32)),
        PROTOARC_VALUE_DOUBLE => FieldValue::Scalar(Scalar::Double(v.f64)),
        PROTOARC_VALUE_ENUM => FieldValue::Scalar(Scalar::Enum(narrow_i32(v.i)?)),
        PROTOARC_VALUE_BYTES => {
            // SAFETY: per what the caller guarantees.
            let b = unsafe { bytes_arg(v.ptr, v.len)? };
            FieldValue::Bytes(Bytes::copy_from_slice(b))
        }
        PROTOARC_VALUE_STRING => {
            // SAFETY: per what the caller guarantees.
            let b = unsafe { bytes_arg(v.ptr, v.len)? };
            FieldValue::String(Arc::from(
                std::str::from_utf8(b).map_err(|_| PROTOARC_ERR_INVALID_ARG)?,
            ))
        }
        _ => return Err(PROTOARC_ERR_INVALID_ARG),
    })
}

fn scalar_value(kind: u32) -> ProtoarcValue {
    ProtoarcValue {
        kind,
        reserved: 0,
        i: 0,
        u: 0,
        f64: 0.0,
        ptr: std::ptr::null(),
        len: 0,
    }
}

/// # Safety
/// `out` must be NULL or writable for `T`.
unsafe fn write_out<T>(out: *mut T, value: T) -> Status {
    if out.is_null() {
        return Err(PROTOARC_ERR_INVALID_ARG);
    }
    // SAFETY: non-null and writable per what the caller guarantees.
    unsafe { out.write(value) };
    Ok(())
}

fn desc_arg(ptr: *const u8, len: usize) -> Result<TreeDesc, i32> {
    // SAFETY: the header requires desc_ptr[0..desc_len] readable during the call.
    let bytes = unsafe { bytes_arg(ptr, len)? };
    let desc = TreeDesc::decode(bytes).map_err(|e| view_status(&e))?;
    if desc.algorithm != AlgorithmId::SHA256 {
        return Err(PROTOARC_ERR_BAD_DESC);
    }
    Ok(desc)
}

static SHA256: Sha256Alg = Sha256Alg::new();

// ---- Status names --------------------------------------------------------------------------

/// Static, NUL-terminated name of `status`.
#[unsafe(no_mangle)]
pub extern "C" fn protoarc_status_name(status: i32) -> *const c_char {
    let name: &'static [u8] = match status {
        PROTOARC_OK => b"PROTOARC_OK\0",
        PROTOARC_ERR_INVALID_ARG => b"PROTOARC_ERR_INVALID_ARG\0",
        PROTOARC_ERR_MISSING_CHUNK => b"PROTOARC_ERR_MISSING_CHUNK\0",
        PROTOARC_ERR_CORRUPT => b"PROTOARC_ERR_CORRUPT\0",
        PROTOARC_ERR_NOT_FOUND => b"PROTOARC_ERR_NOT_FOUND\0",
        PROTOARC_ERR_WRONG_KIND => b"PROTOARC_ERR_WRONG_KIND\0",
        PROTOARC_ERR_NOT_CONTIGUOUS => b"PROTOARC_ERR_NOT_CONTIGUOUS\0",
        PROTOARC_ERR_ALLOC => b"PROTOARC_ERR_ALLOC\0",
        PROTOARC_ERR_STORE => b"PROTOARC_ERR_STORE\0",
        PROTOARC_ERR_BAD_DIFF => b"PROTOARC_ERR_BAD_DIFF\0",
        PROTOARC_ERR_BAD_DESC => b"PROTOARC_ERR_BAD_DESC\0",
        PROTOARC_ERR_EDIT_REFUSED => b"PROTOARC_ERR_EDIT_REFUSED\0",
        PROTOARC_ERR_INEXACT_PATH => b"PROTOARC_ERR_INEXACT_PATH\0",
        PROTOARC_ERR_INTERNAL => b"PROTOARC_ERR_INTERNAL\0",
        _ => b"PROTOARC_UNKNOWN_STATUS\0",
    };
    name.as_ptr().cast()
}

// ---- Tree descriptor -----------------------------------------------------------------------

/// Write a tree descriptor into `out[0..out_cap]`; see the header.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes and `out_len` writable, or either NULL.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn protoarc_desc_encode(
    algorithm: u8,
    redaction_mode: u8,
    inline_bytes_threshold: u64,
    chunk_size: u64,
    arity: u64,
    list_threshold: u64,
    list_chunk_size: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| {
        if out.is_null() || out_len.is_null() || out_cap < PROTOARC_DESC_MAX_LEN {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        let to_usize = |v: u64| usize::try_from(v).map_err(|_| PROTOARC_ERR_INVALID_ARG);
        let chunk_config = ChunkTreeConfig {
            inline_bytes_threshold: to_usize(inline_bytes_threshold)?,
            chunk_size: to_usize(chunk_size)?,
            arity: to_usize(arity)?,
        };
        chunk_config
            .validate()
            .map_err(|_| PROTOARC_ERR_INVALID_ARG)?;
        // Format v3 constants: TreeDesc version 2 records them and refuses any other value.
        if list_threshold != PROTOARC_LIST_THRESHOLD || list_chunk_size != PROTOARC_LIST_CHUNK_SIZE
        {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        let algorithm = AlgorithmId::from_u8(algorithm).map_err(|_| PROTOARC_ERR_INVALID_ARG)?;
        // core/E5.1.1: the redaction mode the tree was created with.
        let mode = RedactionMode::from_u8(redaction_mode).ok_or(PROTOARC_ERR_INVALID_ARG)?;
        let bytes = TreeDesc {
            algorithm,
            mode,
            chunk_config,
            map_scheme: protoarc_tree::MapScheme::Inline,
        }
        .encode();
        // SAFETY: `out` holds at least PROTOARC_DESC_MAX_LEN >= bytes.len() writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        // SAFETY: checked non-null above; writable per what the caller guarantees.
        unsafe { write_out(out_len, bytes.len()) }
    })
}

// ---- Layer 1: view -------------------------------------------------------------------------

/// The caller's reader, called back for every chunk.
#[derive(Clone, Copy)]
struct CReader {
    ctx: *mut c_void,
    read: ReadChunkFn,
}

impl ChunkReader for CReader {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        // SAFETY: the header requires read_chunk to be callable with ctx and a 32-byte hash.
        let s = unsafe { (self.read)(self.ctx, hash.as_bytes().as_ptr()) };
        if s.ptr.is_null() {
            return None;
        }
        // SAFETY: the header requires lent chunks to stay valid and unchanged while the view
        // (or, for a store, the fork call) that borrows this reader is alive.
        Some(unsafe { std::slice::from_raw_parts(s.ptr, s.len) })
    }
}

/// An open view. `reader` is a heap allocation owned by the view, freed in `Drop` after
/// `view` (which borrows it) is gone.
pub struct ProtoarcView {
    view: Option<ColdView<'static, CReader>>,
    reader: *mut CReader,
}

impl Drop for ProtoarcView {
    fn drop(&mut self) {
        self.view = None;
        // SAFETY: `reader` came from `Box::into_raw` in `protoarc_view_open`, and the only
        // borrow of it (`view`) was dropped above.
        drop(unsafe { Box::from_raw(self.reader) });
    }
}

impl ProtoarcView {
    fn cold(&mut self) -> &mut ColdView<'static, CReader> {
        self.view.as_mut().expect("view is set until drop")
    }
}

/// Open a view; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_view_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_open(
    reader: *const ProtoarcChunkReader,
    root_hash: *const u8,
    desc_ptr: *const u8,
    desc_len: usize,
    out_view: *mut *mut ProtoarcView,
) -> i32 {
    guard(|| {
        if reader.is_null() || out_view.is_null() {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        // SAFETY: non-null and readable as the header requires.
        let r = unsafe { *reader };
        let read = r.read_chunk.ok_or(PROTOARC_ERR_INVALID_ARG)?;
        // SAFETY: 32 readable bytes as the header requires.
        let root = unsafe { hash_arg(root_hash)? };
        let desc = desc_arg(desc_ptr, desc_len)?;
        let reader = Box::into_raw(Box::new(CReader { ctx: r.ctx, read }));
        // SAFETY: `reader` stays allocated until `ProtoarcView::drop` frees it, after the
        // `ColdView` borrowing it is dropped, so the borrow never outlives it.
        let reader_ref: &'static CReader = unsafe { &*reader };
        let view = match ColdView::open(reader_ref, root, desc) {
            Ok(v) => v,
            Err(e) => {
                // SAFETY: nothing borrows `reader` any more.
                drop(unsafe { Box::from_raw(reader) });
                return Err(view_status(&e));
            }
        };
        let handle = Box::into_raw(Box::new(ProtoarcView {
            view: Some(view),
            reader,
        }));
        // SAFETY: checked non-null; writable as the header requires.
        unsafe { write_out(out_view, handle) }
    })
}

/// Close a view; see the header.
///
/// # Safety
/// `view` must be NULL or a live view from `protoarc_view_open`, with no live drafts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_close(view: *mut ProtoarcView) {
    let _ = guard(|| {
        if !view.is_null() {
            // SAFETY: a live handle from `protoarc_view_open`, closed once.
            drop(unsafe { Box::from_raw(view) });
        }
        Ok(())
    });
}

/// # Safety
/// `view` must be NULL or a live view handle not used elsewhere during the call.
unsafe fn view_arg<'a>(view: *mut ProtoarcView) -> Result<&'a mut ProtoarcView, i32> {
    // SAFETY: per what the caller guarantees.
    unsafe { view.as_mut() }.ok_or(PROTOARC_ERR_INVALID_ARG)
}

/// Read bytes or a string; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_view_get_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_get_bytes(
    view: *mut ProtoarcView,
    path: ProtoarcPath,
    out: *mut ProtoarcSlice,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let view = unsafe { view_arg(view)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        let got = view
            .cold()
            .get_bytes(&path)
            .map_err(|e| view_status(&e))?
            .ok_or(PROTOARC_ERR_NOT_FOUND)?;
        // Inline values live in nodes the view keeps until it is closed; borrowed values live
        // in the reader's chunks.
        let slice = match &got {
            ViewBytes::Borrowed(b) => ProtoarcSlice {
                ptr: b.as_ptr(),
                len: b.len(),
            },
            other => ProtoarcSlice {
                ptr: other.as_slice().as_ptr(),
                len: other.as_slice().len(),
            },
        };
        // SAFETY: as the header requires.
        unsafe { write_out(out, slice) }
    })
}

/// Read a scalar; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_view_get_scalar`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_get_scalar(
    view: *mut ProtoarcView,
    path: ProtoarcPath,
    out: *mut ProtoarcValue,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let view = unsafe { view_arg(view)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        let value = view
            .cold()
            .get(&path)
            .map_err(|e| view_status(&e))?
            .ok_or(PROTOARC_ERR_NOT_FOUND)?;
        let FieldValue::Scalar(s) = value else {
            return Err(PROTOARC_ERR_WRONG_KIND);
        };
        let v = match s {
            Scalar::Bool(b) => ProtoarcValue {
                u: u64::from(b),
                ..scalar_value(PROTOARC_VALUE_BOOL)
            },
            Scalar::Int32(i) => ProtoarcValue {
                i: i64::from(i),
                ..scalar_value(PROTOARC_VALUE_INT32)
            },
            Scalar::Int64(i) => ProtoarcValue {
                i,
                ..scalar_value(PROTOARC_VALUE_INT64)
            },
            Scalar::Uint32(u) => ProtoarcValue {
                u: u64::from(u),
                ..scalar_value(PROTOARC_VALUE_UINT32)
            },
            Scalar::Uint64(u) => ProtoarcValue {
                u,
                ..scalar_value(PROTOARC_VALUE_UINT64)
            },
            Scalar::Float(f) => ProtoarcValue {
                f64: f64::from(f),
                ..scalar_value(PROTOARC_VALUE_FLOAT)
            },
            Scalar::Double(f) => ProtoarcValue {
                f64: f,
                ..scalar_value(PROTOARC_VALUE_DOUBLE)
            },
            Scalar::Enum(i) => ProtoarcValue {
                i: i64::from(i),
                ..scalar_value(PROTOARC_VALUE_ENUM)
            },
            _ => return Err(PROTOARC_ERR_WRONG_KIND),
        };
        // SAFETY: as the header requires.
        unsafe { write_out(out, v) }
    })
}

/// Read a length or count; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_view_get_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_get_len(
    view: *mut ProtoarcView,
    path: ProtoarcPath,
    out: *mut usize,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let view = unsafe { view_arg(view)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        let len = view
            .cold()
            .value_len(&path)
            .map_err(|e| view_status(&e))?
            .ok_or(PROTOARC_ERR_NOT_FOUND)?;
        // SAFETY: as the header requires.
        unsafe { write_out(out, len) }
    })
}

/// Read a value's structural hash; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_view_get_hash`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_view_get_hash(
    view: *mut ProtoarcView,
    path: ProtoarcPath,
    out: *mut u8,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let view = unsafe { view_arg(view)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        let hash = view
            .cold()
            .value_hash(&path)
            .map_err(|e| view_status(&e))?
            .ok_or(PROTOARC_ERR_NOT_FOUND)?;
        if out.is_null() {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        // SAFETY: non-null and 32 writable bytes as the header requires.
        unsafe { std::ptr::copy_nonoverlapping(hash.as_bytes().as_ptr(), out, 32) };
        Ok(())
    })
}

// ---- Layer 1: draft ------------------------------------------------------------------------

/// An open draft. `draft` borrows `root` and `store`, both owned here at stable heap
/// addresses and dropped after it; `store` borrows the view's reader, so the view must
/// outlive the draft (the requirements stated in the header).
pub struct ProtoarcDraft {
    draft: Option<ProtoDraft<'static>>,
    store: *mut ReaderStore<'static, CReader>,
    root: *const ProtoNode,
}

impl Drop for ProtoarcDraft {
    fn drop(&mut self) {
        self.draft = None;
        // SAFETY: both pointers came from `into_raw` in `protoarc_draft_new`; the only
        // borrow of them (`draft`) was dropped above.
        unsafe {
            drop(Box::from_raw(self.store));
            drop(Arc::from_raw(self.root));
        }
    }
}

impl ProtoarcDraft {
    fn inner(&mut self) -> &mut ProtoDraft<'static> {
        self.draft.as_mut().expect("draft is set until drop")
    }
}

/// Start a draft; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_new(
    view: *mut ProtoarcView,
    out_draft: *mut *mut ProtoarcDraft,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let view = unsafe { view_arg(view)? };
        if out_draft.is_null() {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        let cold = view.cold();
        let root = Arc::into_raw(Arc::clone(cold.root().root()));
        let store = Box::into_raw(Box::new(cold.store()));
        // SAFETY: `root` and `store` stay allocated until `ProtoarcDraft::drop` frees them,
        // after the draft borrowing them; `store` borrows the view's reader, which the
        // header requires to outlive the draft.
        let (root_ref, store_ref): (&'static ProtoNode, &'static ReaderStore<'static, CReader>) =
            unsafe { (&*root, &*store) };
        let draft =
            ProtoDraft::with_store(root_ref, store_ref, &SHA256, DecodeOptions::untrusted());
        let handle = Box::into_raw(Box::new(ProtoarcDraft {
            draft: Some(draft),
            store,
            root,
        }));
        // SAFETY: checked non-null; writable as the header requires.
        unsafe { write_out(out_draft, handle) }
    })
}

/// Free a draft; see the header.
///
/// # Safety
/// `draft` must be NULL or a live draft from `protoarc_draft_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_free(draft: *mut ProtoarcDraft) {
    let _ = guard(|| {
        if !draft.is_null() {
            // SAFETY: a live handle from `protoarc_draft_new`, freed once.
            drop(unsafe { Box::from_raw(draft) });
        }
        Ok(())
    });
}

/// # Safety
/// `draft` must be NULL or a live draft handle not used elsewhere during the call.
unsafe fn draft_arg<'a>(draft: *mut ProtoarcDraft) -> Result<&'a mut ProtoarcDraft, i32> {
    // SAFETY: per what the caller guarantees.
    unsafe { draft.as_mut() }.ok_or(PROTOARC_ERR_INVALID_ARG)
}

fn edit_status(e: ArcError) -> i32 {
    arc_status(&e, Op::Edit)
}

/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_set`.
unsafe fn draft_set(draft: *mut ProtoarcDraft, path: ProtoarcPath, value: FieldValue) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let draft = unsafe { draft_arg(draft)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        draft.inner().set(path, value).map_err(edit_status)?;
        Ok(())
    })
}

/// Set a value; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_set`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_set(
    draft: *mut ProtoarcDraft,
    path: ProtoarcPath,
    value: *const ProtoarcValue,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let value = unsafe { value_arg(value)? };
        // SAFETY: as the header requires.
        match unsafe { draft_set(draft, path, value) } {
            PROTOARC_OK => Ok(()),
            code => Err(code),
        }
    })
}

macro_rules! typed_setter {
    ($(#[$doc:meta])* $name:ident, $ty:ty, |$v:ident| $make:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        /// Pointer arguments must satisfy the requirements stated in the header for this function.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(draft: *mut ProtoarcDraft, path: ProtoarcPath, $v: $ty) -> i32 {
            // SAFETY: as the header requires.
            unsafe { draft_set(draft, path, $make) }
        }
    };
}

typed_setter!(
    /// Set a bool (non-zero is true).
    protoarc_draft_set_bool,
    c_int,
    |value| FieldValue::Scalar(Scalar::Bool(value != 0))
);
typed_setter!(
    /// Set an int32.
    protoarc_draft_set_int32,
    i32,
    |value| FieldValue::Scalar(Scalar::Int32(value))
);
typed_setter!(
    /// Set an int64.
    protoarc_draft_set_int64,
    i64,
    |value| FieldValue::Scalar(Scalar::Int64(value))
);
typed_setter!(
    /// Set a uint32.
    protoarc_draft_set_uint32,
    u32,
    |value| FieldValue::Scalar(Scalar::Uint32(value))
);
typed_setter!(
    /// Set a uint64.
    protoarc_draft_set_uint64,
    u64,
    |value| FieldValue::Scalar(Scalar::Uint64(value))
);
typed_setter!(
    /// Set a float.
    protoarc_draft_set_float,
    f32,
    |value| FieldValue::Scalar(Scalar::Float(value))
);
typed_setter!(
    /// Set a double.
    protoarc_draft_set_double,
    f64,
    |value| FieldValue::Scalar(Scalar::Double(value))
);
typed_setter!(
    /// Set an enum.
    protoarc_draft_set_enum,
    i32,
    |value| FieldValue::Scalar(Scalar::Enum(value))
);

/// Set bytes (copied); see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_set_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_set_bytes(
    draft: *mut ProtoarcDraft,
    path: ProtoarcPath,
    ptr: *const u8,
    len: usize,
) -> i32 {
    let value = ProtoarcValue {
        ptr,
        len,
        ..scalar_value(PROTOARC_VALUE_BYTES)
    };
    // SAFETY: as the header requires; `value` is a local.
    unsafe { protoarc_draft_set(draft, path, &value) }
}

/// Set a UTF-8 string (copied); see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_set_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_set_string(
    draft: *mut ProtoarcDraft,
    path: ProtoarcPath,
    ptr: *const c_char,
    len: usize,
) -> i32 {
    let value = ProtoarcValue {
        ptr: ptr.cast(),
        len,
        ..scalar_value(PROTOARC_VALUE_STRING)
    };
    // SAFETY: as the header requires; `value` is a local.
    unsafe { protoarc_draft_set(draft, path, &value) }
}

/// Append to a list; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_push`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_push(
    draft: *mut ProtoarcDraft,
    path: ProtoarcPath,
    value: *const ProtoarcValue,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let draft = unsafe { draft_arg(draft)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        // SAFETY: as the header requires.
        let value = unsafe { value_arg(value)? };
        draft.inner().push(path, value).map_err(edit_status)?;
        Ok(())
    })
}

/// Remove a value; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_remove`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_remove(
    draft: *mut ProtoarcDraft,
    path: ProtoarcPath,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let draft = unsafe { draft_arg(draft)? };
        // SAFETY: as the header requires.
        let path = unsafe { path_arg(path)? };
        draft.inner().remove(path).map_err(edit_status)?;
        Ok(())
    })
}

/// Encode the draft's canonical diff into a caller-allocated buffer; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_draft_finish_diff`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_draft_finish_diff(
    draft: *mut ProtoarcDraft,
    alloc: *const ProtoarcAllocator,
    out: *mut ProtoarcSlice,
) -> i32 {
    guard(|| {
        // SAFETY: as the header requires.
        let draft = unsafe { draft_arg(draft)? };
        if alloc.is_null() || out.is_null() {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        // SAFETY: non-null and readable as the header requires.
        let a = unsafe { *alloc };
        let alloc_fn = a.alloc.ok_or(PROTOARC_ERR_INVALID_ARG)?;
        let bytes = draft.inner().diff().encode().map_err(|e| diff_status(&e))?;
        // SAFETY: the header requires alloc to return NULL or `len` writable bytes.
        let buf = unsafe { alloc_fn(a.ctx, bytes.len()) };
        if buf.is_null() {
            return Err(PROTOARC_ERR_ALLOC);
        }
        // SAFETY: `buf` holds `bytes.len()` writable bytes not overlapping `bytes`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
        // SAFETY: checked non-null; writable as the header requires.
        unsafe {
            write_out(
                out,
                ProtoarcSlice {
                    ptr: buf,
                    len: bytes.len(),
                },
            )
        }
    })
}

// ---- Layer 2: fork -------------------------------------------------------------------------

/// The caller's chunk store as a [`BlockStore`]. `get` copies a lent block into an
/// `Arc<[u8]>`; a fork asks only for node blocks along edited paths.
struct CStore {
    reader: CReader,
    ctx: *mut c_void,
    put: PutChunkFn,
}

impl BlockStore for CStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.reader.read_chunk(hash).map(Arc::from))
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        // SAFETY: the header requires put_chunk to be callable with ctx, a 32-byte hash and
        // a block valid for the call.
        let rc = unsafe {
            (self.put)(
                self.ctx,
                hash.as_bytes().as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("put_chunk returned {rc}").into())
        }
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.reader.read_chunk(hash).is_some())
    }
}

/// Apply diff bytes to a stored tree; see the header.
///
/// # Safety
/// Pointer arguments must satisfy the requirements stated in the header for `protoarc_fork`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn protoarc_fork(
    store: *const ProtoarcChunkStore,
    root_hash: *const u8,
    diff_bytes: ProtoarcSlice,
    new_root_out: *mut u8,
) -> i32 {
    guard(|| {
        if store.is_null() || new_root_out.is_null() {
            return Err(PROTOARC_ERR_INVALID_ARG);
        }
        // SAFETY: non-null and readable as the header requires.
        let s = unsafe { *store };
        let read = s.read_chunk.ok_or(PROTOARC_ERR_INVALID_ARG)?;
        let put = s.put_chunk.ok_or(PROTOARC_ERR_INVALID_ARG)?;
        let desc = desc_arg(s.desc_ptr, s.desc_len)?;
        // SAFETY: 32 readable bytes as the header requires.
        let root = unsafe { hash_arg(root_hash)? };
        // SAFETY: readable for the call as the header requires.
        let diff_bytes = unsafe { bytes_arg(diff_bytes.ptr, diff_bytes.len)? };
        let cfg = desc.chunk_config;
        let diff = FieldDiff::decode(diff_bytes, cfg, desc.mode).map_err(|e| diff_status(&e))?;

        let cstore = CStore {
            reader: CReader { ctx: s.ctx, read },
            ctx: s.ctx,
            put,
        };
        let opts = DecodeOptions::untrusted();
        let base =
            ProtoArc::from_cold_with_alg_and_config(root, &SHA256, &cstore, &opts, cfg, desc.mode)
                .map_err(|e| arc_status(&e, Op::Read))?;
        let forked = base
            .fork_with_store(&diff, &SHA256, &cstore, &opts)
            .map_err(edit_status)?;
        let new_root = forked
            .dehydrate(&cstore)
            .map_err(|e| arc_status(&e, Op::Edit))?;
        // SAFETY: non-null and 32 writable bytes as the header requires.
        unsafe { std::ptr::copy_nonoverlapping(new_root.as_bytes().as_ptr(), new_root_out, 32) };
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn guard_turns_a_panic_into_internal() {
        let code = guard(|| panic!("boom"));
        assert_eq!(code, PROTOARC_ERR_INTERNAL);
        assert_eq!(guard(|| Err(PROTOARC_ERR_STORE)), PROTOARC_ERR_STORE);
        assert_eq!(guard(|| Ok(())), PROTOARC_OK);
    }

    #[test]
    fn abi_version_matches_the_header() {
        assert_eq!(protoarc_abi_version(), PROTOARC_C_ABI_VERSION);
        let header = include_str!("../include/protoarc_c.h");
        let line = format!("#define PROTOARC_C_ABI_VERSION {PROTOARC_C_ABI_VERSION}u");
        assert!(header.contains(&line), "header lacks `{line}`");
    }

    #[test]
    fn edit_errors_map_by_operation() {
        // A list nested directly in a list is a value the tree refuses when it hashes the
        // edited tree, as protoarc_fork does when it stores the fork: a rule error.
        let base = ProtoArc::from_node(Arc::new(ProtoNode::empty(RedactionMode::None)));
        let nested =
            FieldValue::repeated(vec![FieldValue::repeated(vec![FieldValue::string("x")])]);
        let edited = base
            .fork(&FieldDiff::new(vec![protoarc_tree::FieldEdit::set(
                FieldPath::fields(&[1]),
                nested,
            )]))
            .unwrap();
        let refused = edited
            .dehydrate(&protoarc_tree::MemStore::default())
            .unwrap_err();
        assert!(matches!(refused, ArcError::Rule(_)), "{refused:?}");
        assert_eq!(arc_status(&refused, Op::Edit), PROTOARC_ERR_EDIT_REFUSED);
        assert_eq!(arc_status(&refused, Op::Read), PROTOARC_ERR_CORRUPT);

        let h = TreeHash::sha256([7; 32]);
        assert_eq!(
            arc_status(&ArcError::ColdBytes(h), Op::Edit),
            PROTOARC_ERR_EDIT_REFUSED
        );
        assert_eq!(
            arc_status(&ArcError::ColdBytes(h), Op::Read),
            PROTOARC_ERR_WRONG_KIND
        );
        assert_eq!(
            arc_status(&ArcError::ColdNode(h), Op::Edit),
            PROTOARC_ERR_INTERNAL
        );
        assert_eq!(
            arc_status(&ArcError::DecodeBlock("x".into()), Op::Edit),
            PROTOARC_ERR_CORRUPT
        );
        assert_eq!(
            arc_status(&ArcError::IndexOutOfBounds { index: 3, len: 1 }, Op::Edit),
            PROTOARC_ERR_EDIT_REFUSED
        );
    }

    #[test]
    fn status_names_are_static_and_total() {
        let name = |s| {
            // SAFETY: protoarc_status_name always returns a static NUL-terminated string.
            unsafe { CStr::from_ptr(protoarc_status_name(s)) }
                .to_str()
                .unwrap()
        };
        assert_eq!(name(PROTOARC_OK), "PROTOARC_OK");
        assert_eq!(
            name(PROTOARC_ERR_NOT_CONTIGUOUS),
            "PROTOARC_ERR_NOT_CONTIGUOUS"
        );
        assert_eq!(name(12345), "PROTOARC_UNKNOWN_STATUS");
    }

    #[test]
    fn null_and_malformed_arguments_are_refused() {
        let mut out = [0u8; PROTOARC_DESC_MAX_LEN];
        let mut len = 0usize;
        // SAFETY: valid buffers; the calls are expected to refuse before writing.
        unsafe {
            assert_eq!(
                protoarc_desc_encode(
                    1,
                    PROTOARC_REDACTION_NONE,
                    256,
                    0,
                    4,
                    16,
                    16,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len
                ),
                PROTOARC_ERR_INVALID_ARG
            );
            assert_eq!(
                protoarc_desc_encode(
                    1,
                    PROTOARC_REDACTION_NONE,
                    256,
                    4096,
                    4,
                    16,
                    16,
                    out.as_mut_ptr(),
                    8,
                    &mut len
                ),
                PROTOARC_ERR_INVALID_ARG
            );
            // core/E5.1.2: the list collection threshold and chunk size are format v3's.
            for (threshold, chunk) in [(15, 16), (17, 16), (16, 8), (16, 32), (0, 0)] {
                assert_eq!(
                    protoarc_desc_encode(
                        1,
                        PROTOARC_REDACTION_NONE,
                        256,
                        4096,
                        4,
                        threshold,
                        chunk,
                        out.as_mut_ptr(),
                        out.len(),
                        &mut len
                    ),
                    PROTOARC_ERR_INVALID_ARG,
                    "({threshold}, {chunk})"
                );
            }
            assert_eq!(
                protoarc_desc_encode(
                    1,
                    PROTOARC_REDACTION_NONE,
                    256,
                    4096,
                    4,
                    16,
                    16,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len
                ),
                PROTOARC_OK
            );
            assert_eq!(
                TreeDesc::decode(&out[..len])
                    .unwrap()
                    .chunk_config
                    .chunk_size,
                4096
            );
            // core/E5.0.2: the same arguments now write a version 2 descriptor (format v3),
            // ending with the list collection threshold and chunk size.
            assert_eq!(&out[..5], b"PATD\x02");
            assert_eq!(
                &out[len - 2..len],
                &[
                    protoarc_tree::COLLECTION_THRESHOLD as u8,
                    protoarc_tree::COLLECTION_CHUNK_SIZE as u8
                ]
            );

            let mut view = std::ptr::null_mut();
            assert_eq!(
                protoarc_view_open(
                    std::ptr::null(),
                    [0u8; 32].as_ptr(),
                    out.as_ptr(),
                    len,
                    &mut view
                ),
                PROTOARC_ERR_INVALID_ARG
            );
            let no_fn = ProtoarcChunkReader {
                ctx: std::ptr::null_mut(),
                read_chunk: None,
            };
            assert_eq!(
                protoarc_view_open(&no_fn, [0u8; 32].as_ptr(), out.as_ptr(), len, &mut view),
                PROTOARC_ERR_INVALID_ARG
            );
            assert!(view.is_null());

            let empty = ProtoarcPath {
                steps: std::ptr::null(),
                len: 0,
            };
            assert_eq!(path_arg(empty).unwrap_err(), PROTOARC_ERR_INVALID_ARG);
            let zero = ProtoarcPathStep {
                field_number: 0,
                subscript: PROTOARC_SUB_NONE,
                index: 0,
                key_int: 0,
                key_str: std::ptr::null(),
                key_str_len: 0,
                range_start: 0,
                range_end: 0,
                range_has_start: 0,
                range_has_end: 0,
                range_inclusive: 0,
                reserved: [0; 5],
            };
            let p = ProtoarcPath {
                steps: &zero,
                len: 1,
            };
            assert_eq!(path_arg(p).unwrap_err(), PROTOARC_ERR_INVALID_ARG);

            let bad_utf8 = ProtoarcValue {
                ptr: [0xffu8].as_ptr(),
                len: 1,
                ..scalar_value(PROTOARC_VALUE_STRING)
            };
            assert_eq!(value_arg(&bad_utf8).unwrap_err(), PROTOARC_ERR_INVALID_ARG);

            protoarc_view_close(std::ptr::null_mut());
            protoarc_draft_free(std::ptr::null_mut());
        }
    }

    unsafe extern "C" fn no_chunks(_ctx: *mut c_void, _hash: *const u8) -> ProtoarcSlice {
        ProtoarcSlice {
            ptr: std::ptr::null(),
            len: 0,
        }
    }

    unsafe extern "C" fn refuse_put(
        _ctx: *mut c_void,
        _hash: *const u8,
        _ptr: *const u8,
        _len: usize,
    ) -> i32 {
        1
    }

    #[test]
    fn fork_reports_bad_diff_and_missing_root() {
        let desc = TreeDesc::sha256(
            RedactionMode::None,
            protoarc_tree::provisional_chunk_config(),
        )
        .encode();
        let store = ProtoarcChunkStore {
            ctx: std::ptr::null_mut(),
            read_chunk: Some(no_chunks),
            put_chunk: Some(refuse_put),
            desc_ptr: desc.as_ptr(),
            desc_len: desc.len(),
        };
        let mut out = [0u8; 32];
        let junk = b"nope";
        let empty = FieldDiff::default().encode().unwrap();
        // SAFETY: every pointer is valid for its stated length.
        unsafe {
            assert_eq!(
                protoarc_fork(
                    &store,
                    [1u8; 32].as_ptr(),
                    ProtoarcSlice {
                        ptr: junk.as_ptr(),
                        len: junk.len()
                    },
                    out.as_mut_ptr()
                ),
                PROTOARC_ERR_BAD_DIFF
            );
            assert_eq!(
                protoarc_fork(
                    &store,
                    [1u8; 32].as_ptr(),
                    ProtoarcSlice {
                        ptr: empty.as_ptr(),
                        len: empty.len()
                    },
                    out.as_mut_ptr()
                ),
                PROTOARC_ERR_MISSING_CHUNK
            );
        }
    }
}
