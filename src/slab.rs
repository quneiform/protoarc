use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use memmap2::{Mmap, MmapOptions};
use thiserror::Error;

use crate::digest::{TreeHash, hash_bytes_leaf};

const ALIGNMENT: usize = 8;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned when building, sealing, or indexing a frozen-leaf `SlabPin`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SlabError {
    #[error("slab I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("leaf range {offset}..{end} out of bounds for slab length {slab_len}")]
    OutOfBounds {
        offset: usize,
        end: usize,
        slab_len: usize,
    },
    #[error("leaf offset {offset} is not {ALIGNMENT}-byte aligned")]
    UnalignedOffset { offset: usize },
}

/// Lightweight handle returned by `SlabBuilder` before sealing into a `SlabPin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeafRef {
    pub offset: usize,
    pub len: usize,
    pub tree_hash: TreeHash,
}

/// Append-only builder that writes leaves at 8-byte-aligned offsets into a backing file
/// and seals them into an immutable read-only `SlabPin`.
pub struct SlabBuilder {
    file: File,
    cursor: usize,
    is_temp: bool,
}

impl SlabBuilder {
    /// Create a new builder backed by a temporary file in the OS temp directory.
    /// On Unix systems the file is unlinked immediately after creation so the OS
    /// reclaims its storage automatically once all `SlabPin` handles drop.
    pub fn new() -> Result<Self, SlabError> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("protoarc-slab-{pid}-{seq}.bin"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        let _ = std::fs::remove_file(&path);
                    }
                    return Ok(Self {
                        file,
                        cursor: 0,
                        is_temp: true,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SlabError::Io(e)),
            }
        }
    }

    /// Create a new builder backed by an explicit file path (created or truncated).
    ///
    /// Unlike [`Self::new`], sealing an explicit-path slab leaves the caller's file
    /// permissions unchanged so the path can later be rewritten or removed by the caller.
    pub fn at_path(path: impl AsRef<Path>) -> Result<Self, SlabError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            file,
            cursor: 0,
            is_temp: false,
        })
    }

    /// Append a byte slice at the next 8-byte-aligned offset and return its `LeafRef`.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<LeafRef, SlabError> {
        let rem = self.cursor % ALIGNMENT;
        if rem != 0 {
            let pad = ALIGNMENT - rem;
            let zeros = [0u8; ALIGNMENT];
            self.file.write_all(&zeros[..pad])?;
            self.cursor += pad;
        }

        let offset = self.cursor;
        self.file.write_all(bytes)?;
        self.cursor += bytes.len();

        let tree_hash = hash_bytes_leaf(bytes);
        Ok(LeafRef {
            offset,
            len: bytes.len(),
            tree_hash,
        })
    }

    /// Append an `f64` slice in little-endian representation at an 8-byte-aligned offset.
    pub fn push_f64_slice(&mut self, values: &[f64]) -> Result<LeafRef, SlabError> {
        let mut buf = Vec::with_capacity(std::mem::size_of_val(values));
        for &v in values {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        self.push_bytes(&buf)
    }

    /// Append a `u64` slice in little-endian representation at an 8-byte-aligned offset.
    pub fn push_u64_slice(&mut self, values: &[u64]) -> Result<LeafRef, SlabError> {
        let mut buf = Vec::with_capacity(std::mem::size_of_val(values));
        for &v in values {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        self.push_bytes(&buf)
    }

    /// Seal the slab into an immutable, read-only (`PROT_READ`) `SlabPin`.
    /// The writable file descriptor is closed upon sealing.
    pub fn seal(mut self) -> Result<Arc<SlabPin>, SlabError> {
        let logical_len = self.cursor;
        if self.cursor == 0 {
            // Ensure the backing file is non-empty so `mmap` succeeds on all platforms.
            let zeros = [0u8; ALIGNMENT];
            self.file.write_all(&zeros)?;
        }
        self.file.flush()?;

        // Only mark anonymous temp inodes read-only; leave explicit caller paths untouched.
        if self.is_temp
            && let Ok(meta) = self.file.metadata()
        {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            let _ = self.file.set_permissions(perms);
        }

        // SAFETY: `memmap2::MmapOptions::map` requires that the backing file is not mutated
        // or truncated while the mapping is live.
        // - For `SlabBuilder::new()` on Unix, the file was created with `O_EXCL` and unlinked
        //   immediately, marked read-only, and its sole writable fd is dropped below.
        // - For `SlabBuilder::at_path`, the caller is responsible for ensuring no external
        //   process mutates or truncates the backing path while any `SlabPin` is live.
        let mmap = unsafe { MmapOptions::new().map(&self.file)? };
        drop(self.file);

        Ok(Arc::new(SlabPin { mmap, logical_len }))
    }
}

/// Immutable, read-only (`PROT_READ`) memory-mapped slab holding 8-byte-aligned leaves.
pub struct SlabPin {
    mmap: Mmap,
    logical_len: usize,
}

impl fmt::Debug for SlabPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabPin")
            .field("logical_len", &self.logical_len)
            .field("mapped_len", &self.mmap.len())
            .finish()
    }
}

impl SlabPin {
    /// Convenience helper: freeze a single byte slice into its own read-only `SlabPin`.
    pub fn freeze_bytes(bytes: &[u8]) -> Result<FrozenLeaf, SlabError> {
        let mut builder = SlabBuilder::new()?;
        let leaf_ref = builder.push_bytes(bytes)?;
        let slab = builder.seal()?;
        slab.leaf(leaf_ref)
    }

    /// Construct a `FrozenLeaf` handle pointing into this sealed `SlabPin`.
    pub fn leaf(self: &Arc<Self>, leaf_ref: LeafRef) -> Result<FrozenLeaf, SlabError> {
        if !leaf_ref.offset.is_multiple_of(ALIGNMENT) {
            return Err(SlabError::UnalignedOffset {
                offset: leaf_ref.offset,
            });
        }
        let end = leaf_ref
            .offset
            .checked_add(leaf_ref.len)
            .ok_or(SlabError::OutOfBounds {
                offset: leaf_ref.offset,
                end: usize::MAX,
                slab_len: self.logical_len,
            })?;
        if end > self.logical_len {
            return Err(SlabError::OutOfBounds {
                offset: leaf_ref.offset,
                end,
                slab_len: self.logical_len,
            });
        }
        Ok(FrozenLeaf {
            slab: Arc::clone(self),
            offset: leaf_ref.offset,
            len: leaf_ref.len,
            tree_hash: leaf_ref.tree_hash,
        })
    }

    /// Logical byte length written to the slab prior to sealing.
    pub fn len(&self) -> usize {
        self.logical_len
    }

    pub fn is_empty(&self) -> bool {
        self.logical_len == 0
    }

    /// Base pointer of the read-only memory mapping (page-aligned, hence 8-byte aligned).
    pub fn as_ptr(&self) -> *const u8 {
        self.mmap.as_ptr()
    }

    /// View the entire logical slab as a read-only byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.mmap[..self.logical_len]
    }
}

/// Zero-copy handle to an 8-byte-aligned immutable leaf inside a `SlabPin`.
#[derive(Clone)]
pub struct FrozenLeaf {
    slab: Arc<SlabPin>,
    offset: usize,
    len: usize,
    tree_hash: TreeHash,
}

impl fmt::Debug for FrozenLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrozenLeaf")
            .field("offset", &self.offset)
            .field("len", &self.len)
            .field("tree_hash", &self.tree_hash)
            .finish()
    }
}

impl PartialEq for FrozenLeaf {
    fn eq(&self, other: &Self) -> bool {
        self.tree_hash == other.tree_hash && self.as_bytes() == other.as_bytes()
    }
}

impl Eq for FrozenLeaf {}

impl AsRef<[u8]> for FrozenLeaf {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<FrozenLeaf> for Bytes {
    fn from(leaf: FrozenLeaf) -> Self {
        leaf.into_bytes()
    }
}

impl FrozenLeaf {
    pub fn slab(&self) -> &Arc<SlabPin> {
        &self.slab
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Domain-separated [`TreeHash`] (`protoarc:v2:bytes`) of this leaf.
    pub fn tree_hash(&self) -> TreeHash {
        self.tree_hash
    }

    /// Convert this leaf into a zero-copy [`bytes::Bytes`] backed by its [`SlabPin`].
    pub fn into_bytes(self) -> Bytes {
        Bytes::from_owner(self)
    }

    /// Zero-copy read-only byte slice borrowing directly from the `SlabPin`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.slab.mmap[self.offset..self.offset + self.len]
    }

    /// Zero-copy `buffa::MessageView<'a>` borrowing directly from the read-only `SlabPin`.
    pub fn as_buffa_view<'a, M: buffa::MessageView<'a>>(&'a self) -> Result<M, buffa::DecodeError> {
        M::decode_view(self.as_bytes())
    }

    /// Zero-copy 8-byte-aligned `&[f64]` view if the leaf length is a multiple of 8,
    /// the underlying address is properly aligned, and the host is little-endian.
    pub fn as_f64_slice(&self) -> Option<&[f64]> {
        #[cfg(not(target_endian = "little"))]
        {
            return None;
        }
        #[cfg(target_endian = "little")]
        {
            let bytes = self.as_bytes();
            if !bytes.len().is_multiple_of(std::mem::size_of::<f64>()) {
                return None;
            }
            if bytes.is_empty() {
                return Some(&[]);
            }
            if bytes.as_ptr().align_offset(std::mem::align_of::<f64>()) != 0 {
                return None;
            }
            let count = bytes.len() / std::mem::size_of::<f64>();
            // SAFETY: `bytes` borrows from immutable `PROT_READ` `Mmap` alive for `'_`,
            // pointer alignment to `align_of::<f64>()` and exact multiple length were verified,
            // little-endian byte order matches `push_f64_slice`, and every 8-byte bit pattern
            // is a valid `f64`.
            Some(unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<f64>(), count) })
        }
    }

    /// Zero-copy 8-byte-aligned `&[u64]` view if the leaf length is a multiple of 8,
    /// the underlying address is properly aligned, and the host is little-endian.
    pub fn as_u64_slice(&self) -> Option<&[u64]> {
        #[cfg(not(target_endian = "little"))]
        {
            return None;
        }
        #[cfg(target_endian = "little")]
        {
            let bytes = self.as_bytes();
            if !bytes.len().is_multiple_of(std::mem::size_of::<u64>()) {
                return None;
            }
            if bytes.is_empty() {
                return Some(&[]);
            }
            if bytes.as_ptr().align_offset(std::mem::align_of::<u64>()) != 0 {
                return None;
            }
            let count = bytes.len() / std::mem::size_of::<u64>();
            // SAFETY: `bytes` borrows from immutable `PROT_READ` `Mmap` alive for `'_`,
            // pointer alignment to `align_of::<u64>()` and exact multiple length were verified,
            // little-endian byte order matches `push_u64_slice`, and every 8-byte bit pattern
            // is a valid `u64`.
            Some(unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<u64>(), count) })
        }
    }
}
