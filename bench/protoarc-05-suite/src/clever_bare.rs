// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal generic Rust harnesses built strictly over ProtoArc 0.5's exposed database
//! abstractions (`StorageProvider`, `SnapshotView`, `WriteTransaction`, `OrderedReader`,
//! `OrderedWriter`, `OrderedIndexView`, `SpatialIndexView`, and `PublishedManifest`) with ZERO
//! backend-specific DB code:
//!
//! - [`CleverBare<P>`]: **unhashed** generic KV + ordered/spatial store (no Merkle hashing, no
//!   masking, no `CasArena`). Isolates pure storage-trait overhead vs. `Raw DB`.
//! - [`CleverBareHashed<P>`]: **hashed** generic KV store backed by a minimal persistent 16-way
//!   SHA-256 Merkle trie over raw `(key, value)` bytes — **zero ProtoArc schema awareness, zero
//!   selective disclosure/masking, zero `CasArena`**. Enables strict apples-to-apples hashed
//!   comparisons against `ProtoArc 0.5 Provable (+ CasArena)`!

use std::ops::Bound;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use protoarc::provider::{
    PublishedManifest, SnapshotView, StorageProvider, SyncMode, WriteTransaction,
};
use protoarc::{
    HasherAlg, MortonBox, MortonQueryResult, OrderedIndexView, OrderedMapView, Sha256Alg,
    SpatialIndexView, TreeHash,
};

// ---------------------------------------------------------------------------
// CleverBare<P>: Unhashed Generic StorageProvider Harness
// ---------------------------------------------------------------------------

/// Minimal unhashed consumer of ProtoArc 0.5's exposed storage traits.
pub struct CleverBare<'a, P: StorageProvider> {
    provider: &'a P,
    manifest_name: &'a str,
    generation: u64,
}

impl<'a, P: StorageProvider> CleverBare<'a, P> {
    pub fn new(provider: &'a P, manifest_name: &'a str) -> Self {
        Self {
            provider,
            manifest_name,
            generation: 0,
        }
    }

    /// Atomically apply `(index, key, value)` writes through the provider's native
    /// `OrderedWriter` and advance the published manifest generation.
    pub fn put_multi_batch(&mut self, writes: &[(&str, &[u8], &[u8])], sync: SyncMode) {
        let mut tx = self.provider.begin_write().expect("begin_write");
        {
            let writer = tx
                .as_ordered_writer()
                .expect("CleverBare requires provider-native OrderedWriter");
            for &(index, key, val) in writes {
                writer
                    .put_ordered_entry(index, key, val)
                    .expect("put_ordered_entry");
            }
        }
        self.generation += 1;
        tx.publish_manifest(
            self.manifest_name,
            &PublishedManifest::new(self.generation, "clever-bare/1", Vec::new(), b"".as_slice()),
        )
        .expect("publish_manifest");
        tx.commit(sync).expect("commit");
    }

    /// Atomically write a single key-value entry into `index`.
    pub fn put_one(&mut self, index: &str, key: &[u8], val: &[u8], sync: SyncMode) {
        self.put_multi_batch(&[(index, key, val)], sync);
    }

    /// Open a pinned point-in-time read snapshot over `SnapshotView::as_ordered_reader`.
    pub fn snapshot(&self) -> CleverBareSnapshot<P::Snapshot> {
        CleverBareSnapshot {
            snap: self.provider.snapshot().expect("snapshot"),
        }
    }
}

/// Pinned point-in-time read view for [`CleverBare`].
pub struct CleverBareSnapshot<S: SnapshotView> {
    snap: S,
}

impl<S: SnapshotView> CleverBareSnapshot<S> {
    pub fn get(&self, index: &str, key: &[u8]) -> Option<Bytes> {
        let reader = self
            .snap
            .as_ordered_reader()
            .expect("CleverBare requires provider-native OrderedReader");
        OrderedIndexView::new(reader, index)
            .get(key)
            .expect("ordered get")
    }

    pub fn range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Vec<(Vec<u8>, Bytes)> {
        let reader = self
            .snap
            .as_ordered_reader()
            .expect("CleverBare requires provider-native OrderedReader");
        OrderedIndexView::new(reader, index)
            .range(start, end)
            .expect("ordered range")
    }

    pub fn query_box<const D: usize>(
        &self,
        index: &str,
        qbox: &MortonBox<D>,
        max_ranges: usize,
    ) -> MortonQueryResult {
        let reader = self
            .snap
            .as_ordered_reader()
            .expect("CleverBare requires provider-native OrderedReader");
        OrderedIndexView::new(reader, index)
            .query_box(qbox, max_ranges)
            .expect("morton query_box")
    }
}

// ---------------------------------------------------------------------------
// FlatMerkleKv + CleverBareHashed<P>: Minimal Persistent SHA-256 Merkle KV
// ---------------------------------------------------------------------------

/// Minimal persistent 16-way SHA-256 Merkle KV trie over raw byte slices (no Protobuf schema
/// awareness, no `PA3B` encoding, no selective disclosure/masking, no `CasArena`).
#[derive(Clone, Default)]
pub struct FlatMerkleKv {
    root: Option<Arc<FlatNode>>,
}

struct FlatNode {
    prefix: Vec<u8>,
    value: Option<Bytes>,
    children: [Option<Arc<FlatNode>>; 16],
    hash_cache: OnceLock<TreeHash>,
}

impl Clone for FlatNode {
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix.clone(),
            value: self.value.clone(),
            children: self.children.clone(),
            hash_cache: OnceLock::new(),
        }
    }
}

impl FlatNode {
    fn leaf(prefix: Vec<u8>, value: Bytes) -> Self {
        Self {
            prefix,
            value: Some(value),
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        }
    }

    fn root_hash(&self, alg: &Sha256Alg) -> TreeHash {
        *self.hash_cache.get_or_init(|| {
            let mut parts: Vec<Vec<u8>> = Vec::with_capacity(4);
            parts.push(b"CBH1".to_vec());
            parts.push(self.prefix.clone());
            if let Some(v) = &self.value {
                parts.push(vec![1]);
                parts.push(v.to_vec());
            } else {
                parts.push(vec![0]);
            }
            for (nibble, ch) in self.children.iter().enumerate() {
                if let Some(child) = ch {
                    let h = child.root_hash(alg);
                    let mut tag = Vec::with_capacity(33);
                    tag.push(nibble as u8);
                    tag.extend_from_slice(h.as_bytes());
                    parts.push(tag);
                }
            }
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            alg.hash_parts(&refs)
        })
    }
}

fn to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b >> 4);
        out.push(b & 0x0F);
    }
    out
}

fn flat_insert(node: &Arc<FlatNode>, key: &[u8], val: Bytes) -> Arc<FlatNode> {
    let cpl = node
        .prefix
        .iter()
        .zip(key.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if cpl < node.prefix.len() {
        let mut parent = FlatNode {
            prefix: node.prefix[..cpl].to_vec(),
            value: None,
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        };
        let old_nib = node.prefix[cpl];
        let mut shifted = (**node).clone();
        shifted.prefix = node.prefix[cpl + 1..].to_vec();
        parent.children[old_nib as usize] = Some(Arc::new(shifted));
        if cpl == key.len() {
            parent.value = Some(val);
        } else {
            let new_nib = key[cpl];
            parent.children[new_nib as usize] =
                Some(Arc::new(FlatNode::leaf(key[cpl + 1..].to_vec(), val)));
        }
        return Arc::new(parent);
    }
    let mut next = (**node).clone();
    if cpl == key.len() {
        next.value = Some(val);
        return Arc::new(next);
    }
    let nib = key[cpl] as usize;
    let rest = &key[cpl + 1..];
    let child = match &next.children[nib] {
        None => Arc::new(FlatNode::leaf(rest.to_vec(), val)),
        Some(c) => flat_insert(c, rest, val),
    };
    next.children[nib] = Some(child);
    Arc::new(next)
}

impl FlatMerkleKv {
    pub fn new() -> Self {
        Self { root: None }
    }

    pub fn insert(&self, key: &[u8], val: Bytes) -> Self {
        let nibs = to_nibbles(key);
        let root = match &self.root {
            None => Arc::new(FlatNode::leaf(nibs, val)),
            Some(n) => flat_insert(n, &nibs, val),
        };
        Self { root: Some(root) }
    }

    pub fn root_hash(&self, alg: &Sha256Alg) -> TreeHash {
        match &self.root {
            None => alg.hash_parts(&[b"CBH1-EMPTY"]),
            Some(n) => n.root_hash(alg),
        }
    }
}

/// Minimal **hashed** generic consumer of ProtoArc 0.5's exposed storage traits: commits flat
/// entries through `OrderedWriter` AND computes a real cryptographic SHA-256 `FlatMerkleKv`
/// commitment stored in `PublishedManifest` (no Protobuf schema awareness, no masking, no
/// `CasArena`).
pub struct CleverBareHashed<'a, P: StorageProvider> {
    provider: &'a P,
    manifest_name: &'a str,
    generation: u64,
    alg: Sha256Alg,
    pub merkle: FlatMerkleKv,
}

impl<'a, P: StorageProvider> CleverBareHashed<'a, P> {
    pub fn new(provider: &'a P, manifest_name: &'a str) -> Self {
        Self {
            provider,
            manifest_name,
            generation: 0,
            alg: Sha256Alg::new(),
            merkle: FlatMerkleKv::new(),
        }
    }

    /// Update the in-memory `FlatMerkleKv`, compute the canonical SHA-256 root hash, and commit
    /// the dirty entries atomically through `OrderedWriter` + `PublishedManifest`.
    pub fn commit_batch(
        &mut self,
        index: &str,
        writes: &[(&[u8], &[u8])],
        sync: SyncMode,
    ) -> TreeHash {
        for &(k, v) in writes {
            self.merkle = self.merkle.insert(k, Bytes::copy_from_slice(v));
        }
        let root = self.merkle.root_hash(&self.alg);
        self.commit_precomputed(index, writes, root, sync);
        root
    }

    /// Commit already-computed winning-fork entries and their SHA-256 `root` atomically through
    /// `OrderedWriter` + `PublishedManifest`.
    pub fn commit_precomputed(
        &mut self,
        index: &str,
        writes: &[(&[u8], &[u8])],
        root: TreeHash,
        sync: SyncMode,
    ) {
        let mut tx = self.provider.begin_write().expect("begin_write");
        {
            let writer = tx
                .as_ordered_writer()
                .expect("CleverBareHashed requires provider-native OrderedWriter");
            for &(key, val) in writes {
                writer
                    .put_ordered_entry(index, key, val)
                    .expect("put_ordered_entry");
            }
            writer
                .set_ordered_index_root(index, root)
                .expect("set_ordered_index_root");
        }
        self.generation += 1;
        tx.publish_manifest(
            self.manifest_name,
            &PublishedManifest::new(
                self.generation,
                "clever-bare-hashed/1",
                Vec::new(),
                root.as_bytes().to_vec(),
            ),
        )
        .expect("publish_manifest");
        tx.commit(sync).expect("commit");
    }

    pub fn snapshot(&self) -> CleverBareSnapshot<P::Snapshot> {
        CleverBareSnapshot {
            snap: self.provider.snapshot().expect("snapshot"),
        }
    }
}
