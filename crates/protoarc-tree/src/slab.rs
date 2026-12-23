// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use memmap2::{Mmap, MmapOptions};
use thiserror::Error;

use protoarc_rule::{ChunkTreeConfig, HasherAlg, Sha256Alg, TreeHash, hash_bytes_chunk_tree_dyn};

use crate::digest::provisional_chunk_config;

pub(crate) const ALIGNMENT: usize = 8;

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
    #[error("invalid chunk configuration: {0}")]
    Rule(#[from] protoarc_rule::RuleError),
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

    /// Append a byte slice at the next 8-byte-aligned offset and return its `LeafRef`
    /// hashed under SHA-256 and [`provisional_chunk_config`].
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<LeafRef, SlabError> {
        self.push_bytes_with(bytes, &Sha256Alg::new(), &provisional_chunk_config())
    }

    /// Append a byte slice at the next 8-byte-aligned offset, hashing under `alg` and `cfg`.
    pub fn push_bytes_with(
        &mut self,
        bytes: &[u8],
        alg: &dyn HasherAlg,
        cfg: &ChunkTreeConfig,
    ) -> Result<LeafRef, SlabError> {
        cfg.validate()?;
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

        let tree_hash = if bytes.len() <= cfg.inline_bytes_threshold {
            let mut len_buf = [0u8; 10];
            let mut n = 0usize;
            let mut v = bytes.len() as u64;
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    len_buf[n] = b;
                    n += 1;
                    break;
                }
                len_buf[n] = b | 0x80;
                n += 1;
            }
            alg.hash_parts(&[protoarc_rule::TAG_BYTES_ROOT, &len_buf[..n], bytes])
        } else {
            hash_bytes_chunk_tree_dyn(alg, bytes, cfg)?
        };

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
    pub fn seal(mut self) -> Result<Arc<SlabPin>, SlabError> {
        let logical_len = self.cursor;
        if self.cursor == 0 {
            let zeros = [0u8; ALIGNMENT];
            self.file.write_all(&zeros)?;
        }
        self.file.flush()?;

        if self.is_temp
            && let Ok(meta) = self.file.metadata()
        {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            let _ = self.file.set_permissions(perms);
        }

        // SAFETY: `memmap2::MmapOptions::map` requires that the backing file is not mutated
        // or truncated while the mapping is live.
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
    /// Wrap an already sealed read-only mapping whose first `logical_len` bytes hold leaves.
    #[cfg(feature = "mmap-protected-slab")]
    pub(crate) fn from_sealed_map(mmap: Mmap, logical_len: usize) -> Arc<Self> {
        debug_assert!(logical_len <= mmap.len());
        Arc::new(Self { mmap, logical_len })
    }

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

    pub fn len(&self) -> usize {
        self.logical_len
    }

    pub fn is_empty(&self) -> bool {
        self.logical_len == 0
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.mmap.as_ptr()
    }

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

    /// Domain-separated [`TreeHash`] of this leaf.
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

    /// Zero-copy 8-byte-aligned `&[f64]` view if aligned and host is little-endian.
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
            // pointer alignment and multiple length were verified, and every 8-byte pattern is valid `f64`.
            Some(unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<f64>(), count) })
        }
    }

    /// Zero-copy 8-byte-aligned `&[u64]` view if aligned and host is little-endian.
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
            // pointer alignment and multiple length were verified, and every 8-byte pattern is valid `u64`.
            Some(unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<u64>(), count) })
        }
    }
}
