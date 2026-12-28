// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Use-class × epoch data sieving, cut-keyed parallel PRF leaf salting,
//! scoped encrypted-at-rest and namespaced-DA block stores, epochal batch admission,
//! and witness-budget subtree shredding.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use protoarc_rule::TreeHash;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::store::{BlockStore, StoreError};
use crate::v04::ProjectionMask;

/// Magic header for serialized salted leaf inclusion proofs (`"PFS1"`).
pub const SALTED_PROOF_V1_MAGIC: [u8; 4] = *b"PFS1";

/// Domain tags for epoch-salted external Merkle trees (`PHS3`).
pub const TAG_SALTED_LEAF: &[u8] = b"protoarc:v3:salted:leaf";
pub const TAG_SALTED_NODE: &[u8] = b"protoarc:v3:salted:node";
pub const TAG_SALTED_ODD: &[u8] = b"protoarc:v3:salted:odd";
pub const TAG_SALTED_ROOT: &[u8] = b"protoarc:v3:salted:root";
pub const TAG_SHARD_ROLLUP: &[u8] = b"protoarc:v3:shard:rollup";

/// Errors returned by use-class sieving, epoch admission, or scoped encrypted/DA stores.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SieveError {
    #[error("empty plane or field selection authorization fails closed")]
    EmptyAuthorization,
    #[error("unauthorized delivery: recipient lacks required source plane `{0}`")]
    UnauthorizedDelivery(String),
    #[error("live semantic query refused: evidence is sealed at rest without decryption authority")]
    UnsupportedSealedQuery,
    #[error("corrupt cold derived-index envelope")]
    CorruptColdIndex,
    #[error("unknown use class `{0}`")]
    UnknownUseClass(String),
    #[error("unauthorized access to use class `{use_class}` at epoch {epoch}")]
    UnauthorizedClassKey { use_class: String, epoch: u64 },
    #[error("AEAD authentication tag mismatch (tampered ciphertext or wrong class/epoch key)")]
    AuthenticationFailed,
    #[error(
        "epochal batch admission refused: {pending} pending records below anonymity threshold {min_batch}"
    )]
    BatchBelowAnonymityThreshold { pending: usize, min_batch: usize },
    #[error("invalid witness budget {0} (must be >= 256 bytes)")]
    InvalidWitnessBudget(usize),
}

// ── 1. Schema-Declared Use-Class Sieve ───────────────────────────────────────

/// Recursive mapping of named use classes (e.g. `"identity"`, `"cohort_key"`,
/// `"rx_journal"`, `"clinical_notes"`) to `ProjectionMask`s.
///
/// A single field path may belong to multiple use classes simultaneously.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UseClassSieve {
    classes: BTreeMap<String, ProjectionMask>,
    salted_paths: BTreeSet<Vec<u32>>,
}

impl UseClassSieve {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a field path (`&[u32]` tag numbers from root) under one or more use classes.
    pub fn register_path<'a>(
        &mut self,
        path: &[u32],
        use_classes: impl IntoIterator<Item = &'a str>,
        require_epoch_salt: bool,
    ) {
        if path.is_empty() {
            return;
        }
        for cls in use_classes {
            let mask = self.classes.entry(cls.to_string()).or_default();
            insert_path_into_mask(mask, path);
        }
        if require_epoch_salt {
            self.salted_paths.insert(path.to_vec());
        }
    }

    pub fn class_names(&self) -> Vec<&str> {
        self.classes.keys().map(String::as_str).collect()
    }

    pub fn mask_for_class(&self, class_name: &str) -> Result<&ProjectionMask, SieveError> {
        self.classes
            .get(class_name)
            .ok_or_else(|| SieveError::UnknownUseClass(class_name.to_string()))
    }

    /// Compute the union `ProjectionMask` across multiple authorized use classes.
    /// Fails closed (`Err(SieveError::EmptyAuthorization)`) if `class_names` is empty
    /// or resolves to an empty field mask.
    pub fn mask_for_classes(&self, class_names: &[&str]) -> Result<ProjectionMask, SieveError> {
        if class_names.is_empty() {
            return Err(SieveError::EmptyAuthorization);
        }
        let mut combined = ProjectionMask::new();
        for &name in class_names {
            let m = self.mask_for_class(name)?;
            merge_masks(&mut combined, m);
        }
        if combined.fields.is_empty() {
            return Err(SieveError::EmptyAuthorization);
        }
        Ok(combined)
    }

    pub fn requires_epoch_salt(&self, path: &[u32]) -> bool {
        self.salted_paths.contains(path)
    }

    pub fn salted_paths(&self) -> &BTreeSet<Vec<u32>> {
        &self.salted_paths
    }
}

fn insert_path_into_mask(mask: &mut ProjectionMask, path: &[u32]) {
    let head = path[0];
    if path.len() == 1 {
        mask.fields.insert(head, None);
        return;
    }
    match mask.fields.get_mut(&head) {
        Some(None) => {
            // Whole subtree already included.
        }
        Some(Some(sub)) => {
            insert_path_into_mask(sub, &path[1..]);
        }
        None => {
            let mut sub = ProjectionMask::new();
            insert_path_into_mask(&mut sub, &path[1..]);
            mask.fields.insert(head, Some(sub));
        }
    }
}

fn merge_masks(dst: &mut ProjectionMask, src: &ProjectionMask) {
    for (&tag, src_sub) in &src.fields {
        match (dst.fields.get_mut(&tag), src_sub) {
            (_, None) => {
                dst.fields.insert(tag, None);
            }
            (Some(None), Some(_)) => {}
            (Some(Some(d_sub)), Some(s_sub)) => {
                merge_masks(d_sub, s_sub);
            }
            (None, Some(s_sub)) => {
                dst.fields.insert(tag, Some(s_sub.clone()));
            }
        }
    }
}

// ── 2. Cut-Keyed Parallel PRF Salting (`O(1)` = 32 B secret per epoch) ──────

/// Single 32-byte per-Cut secret $K_e$ generating unlinkable per-path leaf salts.
#[derive(Clone, PartialEq, Eq)]
pub struct EpochSaltKey {
    epoch: u64,
    key: [u8; 32],
}

impl EpochSaltKey {
    pub fn from_raw(epoch: u64, key: [u8; 32]) -> Self {
        Self { epoch, key }
    }

    /// Deterministically derive epoch secret $K_e$ from an owner master secret (`32 B` total).
    pub fn derive(owner_master_secret: &[u8; 32], epoch: u64) -> Self {
        let mut ctx = blake3::Hasher::new_derive_key("protoarc:v04:epoch-salt-key");
        ctx.update(owner_master_secret);
        ctx.update(&epoch.to_le_bytes());
        let mut key = [0u8; 32];
        ctx.finalize_xof().fill(&mut key);
        Self { epoch, key }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Derive a leaf's 256-bit PRF salt from `(record_id, canonical_path)`, decoupled
    /// from low-entropy leaf values so zero per-leaf random bytes need to be stored on disk.
    pub fn derive_leaf_salt(&self, record_id: &[u8], canonical_path: &[u32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&(record_id.len() as u32).to_le_bytes());
        h.update(record_id);
        h.update(&(canonical_path.len() as u32).to_le_bytes());
        for &step in canonical_path {
            h.update(&step.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}

/// Compute SHA-256 salted leaf digest `H("protoarc:v3:salted:leaf" || salt || path || value)`.
pub fn hash_salted_leaf(salt: &[u8; 32], path: &[u32], value_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SALTED_LEAF);
    h.update(salt);
    h.update((path.len() as u32).to_le_bytes());
    for &step in path {
        h.update(step.to_le_bytes());
    }
    h.update((value_bytes.len() as u64).to_le_bytes());
    h.update(value_bytes);
    h.finalize().into()
}

fn hash_salted_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SALTED_NODE);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash_salted_odd(only: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SALTED_ODD);
    h.update(only);
    h.finalize().into()
}

fn hash_salted_root(inner: &[u8; 32], total_leaves: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SALTED_ROOT);
    h.update((total_leaves as u64).to_le_bytes());
    h.update(inner);
    h.finalize().into()
}

/// Self-contained inclusion proof for one opened leaf in an epoch-salted external commitment tree.
/// Sibling leaves remain bare 32-byte digests with **zero** sibling salts revealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltedLeafProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub leaf_salt: [u8; 32],
    pub path: Vec<u32>,
    pub value_bytes: Vec<u8>,
    pub siblings: Vec<[u8; 32]>,
}

impl SaltedLeafProof {
    /// Serialize the complete salted proof into `"PFS1"` wire framing for exact byte accounting.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out =
            BytesMut::with_capacity(96 + self.value_bytes.len() + self.siblings.len() * 32);
        out.put_slice(&SALTED_PROOF_V1_MAGIC);
        out.put_u32_le(self.leaf_index as u32);
        out.put_u32_le(self.total_leaves as u32);
        out.put_slice(&self.leaf_salt);
        out.put_u16_le(self.path.len() as u16);
        for &p in &self.path {
            out.put_u32_le(p);
        }
        out.put_u32_le(self.value_bytes.len() as u32);
        out.put_slice(&self.value_bytes);
        out.put_u16_le(self.siblings.len() as u16);
        for s in &self.siblings {
            out.put_slice(s);
        }
        out.to_vec()
    }
}

/// External epoch-salted Merkle commitment tree over a record's flattened `(path, value_bytes)` leaves.
#[derive(Debug, Clone)]
pub struct SaltedRecordTree {
    leaves: Vec<(Vec<u32>, Vec<u8>, [u8; 32])>,
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

impl SaltedRecordTree {
    pub fn build(
        epoch_key: &EpochSaltKey,
        record_id: &[u8],
        entries: &[(Vec<u32>, Vec<u8>)],
    ) -> Self {
        assert!(!entries.is_empty(), "SaltedRecordTree requires >= 1 leaf");
        let mut leaves = Vec::with_capacity(entries.len());
        let mut level0 = Vec::with_capacity(entries.len());
        for (path, val) in entries {
            let salt = epoch_key.derive_leaf_salt(record_id, path);
            let digest = hash_salted_leaf(&salt, path, val);
            leaves.push((path.clone(), val.clone(), salt));
            level0.push(digest);
        }
        let mut levels = vec![level0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            for chunk in prev.chunks(2) {
                if chunk.len() == 2 {
                    next.push(hash_salted_pair(&chunk[0], &chunk[1]));
                } else {
                    // Domain-separated odd promotion (never duplicates a trailing node).
                    next.push(hash_salted_odd(&chunk[0]));
                }
            }
            levels.push(next);
        }
        let root = hash_salted_root(&levels.last().unwrap()[0], leaves.len());
        Self {
            leaves,
            levels,
            root,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn prove_leaf(&self, leaf_index: usize) -> SaltedLeafProof {
        let (ref path, ref val, salt) = self.leaves[leaf_index];
        let mut idx = leaf_index;
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for lvl in &self.levels[..self.levels.len() - 1] {
            if idx.is_multiple_of(2) {
                if idx + 1 < lvl.len() {
                    siblings.push(lvl[idx + 1]);
                }
            } else {
                siblings.push(lvl[idx - 1]);
            }
            idx /= 2;
        }
        SaltedLeafProof {
            leaf_index,
            total_leaves: self.leaves.len(),
            leaf_salt: salt,
            path: path.clone(),
            value_bytes: val.clone(),
            siblings,
        }
    }
}

pub fn verify_salted_leaf_proof(expected_root: [u8; 32], proof: &SaltedLeafProof) -> bool {
    if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
        return false;
    }
    let mut cur = hash_salted_leaf(&proof.leaf_salt, &proof.path, &proof.value_bytes);
    let mut idx = proof.leaf_index;
    let mut width = proof.total_leaves;
    let mut sib_iter = proof.siblings.iter();
    while width > 1 {
        if idx.is_multiple_of(2) {
            if idx + 1 < width {
                let Some(sib) = sib_iter.next() else {
                    return false;
                };
                cur = hash_salted_pair(&cur, sib);
            } else {
                cur = hash_salted_odd(&cur);
            }
        } else {
            let Some(sib) = sib_iter.next() else {
                return false;
            };
            cur = hash_salted_pair(sib, &cur);
        }
        idx /= 2;
        width = width.div_ceil(2);
    }
    if sib_iter.next().is_some() {
        return false;
    }
    hash_salted_root(&cur, proof.total_leaves) == expected_root
}

// ── 3. `(UseClass × Epoch)` Keyed AEAD + Scoped Encrypted-at-Rest & Namespaced DA ──

/// Narrow `(shard_id, use_class, epoch)` capability key derived from an owner master secret.
/// Releasing only a scoped cell key into an isolated worker (or future enclave) keeps the owner's
/// master secret out of the reader and limits any single-session compromise to that
/// `(shard_id, use_class, epoch)` cell.
#[derive(Clone, PartialEq, Eq)]
pub struct ClassEpochKey {
    pub shard_id: u32,
    pub use_class: String,
    pub epoch: u64,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl Drop for ClassEpochKey {
    fn drop(&mut self) {
        self.enc_key.fill(0);
        self.mac_key.fill(0);
    }
}

impl ClassEpochKey {
    pub fn derive(owner_master_secret: &[u8; 32], use_class: &str, epoch: u64) -> Self {
        Self::derive_scoped(owner_master_secret, 0, use_class, epoch)
    }

    pub fn derive_scoped(
        owner_master_secret: &[u8; 32],
        shard_id: u32,
        use_class: &str,
        epoch: u64,
    ) -> Self {
        let mut enc_ctx = blake3::Hasher::new_derive_key("protoarc:v04:class-epoch-enc");
        enc_ctx.update(owner_master_secret);
        enc_ctx.update(&shard_id.to_le_bytes());
        enc_ctx.update(&(use_class.len() as u32).to_le_bytes());
        enc_ctx.update(use_class.as_bytes());
        enc_ctx.update(&epoch.to_le_bytes());
        let mut enc_key = [0u8; 32];
        enc_ctx.finalize_xof().fill(&mut enc_key);

        let mut mac_ctx = blake3::Hasher::new_derive_key("protoarc:v04:class-epoch-mac");
        mac_ctx.update(owner_master_secret);
        mac_ctx.update(&shard_id.to_le_bytes());
        mac_ctx.update(&(use_class.len() as u32).to_le_bytes());
        mac_ctx.update(use_class.as_bytes());
        mac_ctx.update(&epoch.to_le_bytes());
        let mut mac_key = [0u8; 32];
        mac_ctx.finalize_xof().fill(&mut mac_key);

        Self {
            shard_id,
            use_class: use_class.to_string(),
            epoch,
            enc_key,
            mac_key,
        }
    }

    /// Authenticated encryption (`16 B` nonce + ciphertext + `32 B` constant-time keyed BLAKE3 tag).
    pub fn seal(&self, nonce: &[u8; 16], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + plaintext.len() + 32);
        out.extend_from_slice(nonce);
        let start = out.len();
        out.resize(start + plaintext.len(), 0);
        let mut stream = blake3::Hasher::new_keyed(&self.enc_key);
        stream.update(nonce);
        stream.finalize_xof().fill(&mut out[start..]);
        for (dst, &src) in out[start..].iter_mut().zip(plaintext.iter()) {
            *dst ^= src;
        }
        let tag = self.compute_tag(nonce, aad, &out[start..]);
        out.extend_from_slice(tag.as_bytes());
        out
    }

    /// Constant-time authenticated decryption (`blake3::Hash` equality is constant-time).
    pub fn open(&self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, SieveError> {
        if frame.len() < 48 {
            return Err(SieveError::AuthenticationFailed);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&frame[..16]);
        let ct = &frame[16..frame.len() - 32];
        let mut got_tag_bytes = [0u8; 32];
        got_tag_bytes.copy_from_slice(&frame[frame.len() - 32..]);
        let got_tag = blake3::Hash::from_bytes(got_tag_bytes);
        let expected_tag = self.compute_tag(&nonce, aad, ct);
        if got_tag != expected_tag {
            return Err(SieveError::AuthenticationFailed);
        }
        let mut pt = vec![0u8; ct.len()];
        let mut stream = blake3::Hasher::new_keyed(&self.enc_key);
        stream.update(&nonce);
        stream.finalize_xof().fill(&mut pt);
        for (dst, &c) in pt.iter_mut().zip(ct.iter()) {
            *dst ^= c;
        }
        Ok(pt)
    }

    fn compute_tag(&self, nonce: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> blake3::Hash {
        let mut mac = blake3::Hasher::new_keyed(&self.mac_key);
        mac.update(&self.shard_id.to_le_bytes());
        mac.update(&(self.use_class.len() as u32).to_le_bytes());
        mac.update(self.use_class.as_bytes());
        mac.update(&self.epoch.to_le_bytes());
        mac.update(nonce);
        mac.update(&(aad.len() as u64).to_le_bytes());
        mac.update(aad);
        mac.update(&(ciphertext.len() as u64).to_le_bytes());
        mac.update(ciphertext);
        mac.finalize()
    }
}

/// Wrap a narrow `(shard_id, use_class, epoch)` [`ClassEpochKey`] under a recipient envelope
/// secret and authorized mask digest (`study_mask_digest`) via keyed BLAKE3 KDF.
///
/// Establishes the scoped key-delivery envelope for isolated workers and prepares the capability
/// boundary for future hardware enclave integration (does not perform hardware attestation itself).
pub fn wrap_scoped_class_key(
    envelope_secret: &[u8; 32],
    study_mask_digest: &[u8; 32],
    target_key: &ClassEpochKey,
) -> Vec<u8> {
    let transport = ClassEpochKey::derive_scoped(
        envelope_secret,
        target_key.shard_id,
        "scoped-key-envelope",
        target_key.epoch,
    );
    let mut raw = Vec::with_capacity(68);
    raw.extend_from_slice(&target_key.shard_id.to_le_bytes());
    raw.extend_from_slice(&target_key.enc_key);
    raw.extend_from_slice(&target_key.mac_key);
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&target_key.epoch.to_le_bytes());
    nonce[8..12].copy_from_slice(&target_key.shard_id.to_le_bytes());
    transport.seal(&nonce, study_mask_digest, &raw)
}

/// Unwrap and authenticate a scoped [`ClassEpochKey`] sealed by [`wrap_scoped_class_key`],
/// verifying `study_mask_digest`, `shard_id`, and `epoch` fail-closed.
pub fn unwrap_scoped_class_key(
    envelope_secret: &[u8; 32],
    study_mask_digest: &[u8; 32],
    shard_id: u32,
    use_class: &str,
    epoch: u64,
    wrapped: &[u8],
) -> Result<ClassEpochKey, SieveError> {
    let transport =
        ClassEpochKey::derive_scoped(envelope_secret, shard_id, "scoped-key-envelope", epoch);
    let raw = transport.open(study_mask_digest, wrapped)?;
    if raw.len() != 68 {
        return Err(SieveError::AuthenticationFailed);
    }
    let mut got_shard = [0u8; 4];
    got_shard.copy_from_slice(&raw[..4]);
    if u32::from_le_bytes(got_shard) != shard_id {
        return Err(SieveError::AuthenticationFailed);
    }
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&raw[4..36]);
    mac_key.copy_from_slice(&raw[36..68]);
    Ok(ClassEpochKey {
        shard_id,
        use_class: use_class.to_string(),
        epoch,
        enc_key,
        mac_key,
    })
}

/// Deprecated alias for [`wrap_scoped_class_key`].
#[deprecated(note = "renamed to `wrap_scoped_class_key`")]
pub fn wrap_key_for_attested_tee(
    envelope_secret: &[u8; 32],
    study_mask_digest: &[u8; 32],
    target_key: &ClassEpochKey,
) -> Vec<u8> {
    wrap_scoped_class_key(envelope_secret, study_mask_digest, target_key)
}

/// Deprecated alias for [`unwrap_scoped_class_key`].
#[deprecated(note = "renamed to `unwrap_scoped_class_key`")]
pub fn unwrap_key_in_attested_tee(
    envelope_secret: &[u8; 32],
    study_mask_digest: &[u8; 32],
    shard_id: u32,
    use_class: &str,
    epoch: u64,
    wrapped: &[u8],
) -> Result<ClassEpochKey, SieveError> {
    unwrap_scoped_class_key(
        envelope_secret,
        study_mask_digest,
        shard_id,
        use_class,
        epoch,
        wrapped,
    )
}

/// Scoped encrypted-at-rest and index-blinded `BlockStore` adapter keyed by a [`ClassEpochKey`].
///
/// - Storage indices are blinded (`BLAKE3_keyed(index_key, alg_id || raw_hash)`) so untrusted
///   storage operators cannot probe deterministic `TreeHash` digests or correlate blocks across
///   domains at rest.
/// - Every block payload is AEAD-encrypted under a `ClassEpochKey` and authenticated against
///   its canonical `TreeHash`.
pub struct EncryptedBlockStore<S> {
    inner: S,
    index_key: [u8; 32],
    active_key: ClassEpochKey,
    nonce_seq: AtomicU64,
    cipher_bytes_written: AtomicU64,
    cipher_bytes_read: AtomicU64,
}

/// Deprecated alias for [`EncryptedBlockStore`].
#[deprecated(note = "renamed to `EncryptedBlockStore`")]
pub type EncryptedTeeBlockStore<S> = EncryptedBlockStore<S>;

impl<S: BlockStore> EncryptedBlockStore<S> {
    pub fn new(inner: S, index_key: [u8; 32], active_key: ClassEpochKey) -> Self {
        Self {
            inner,
            index_key,
            active_key,
            nonce_seq: AtomicU64::new(1),
            cipher_bytes_written: AtomicU64::new(0),
            cipher_bytes_read: AtomicU64::new(0),
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn cipher_bytes_written(&self) -> u64 {
        self.cipher_bytes_written.load(Ordering::Relaxed)
    }

    pub fn cipher_bytes_read(&self) -> u64 {
        self.cipher_bytes_read.load(Ordering::Relaxed)
    }

    pub fn blind_handle(&self, hash: &TreeHash) -> TreeHash {
        let mut h = blake3::Hasher::new_keyed(&self.index_key);
        h.update(&[hash.algorithm_id().as_u8()]);
        h.update(hash.as_bytes());
        TreeHash::sha256(*h.finalize().as_bytes())
    }
}

impl<S: BlockStore> BlockStore for EncryptedBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        let handle = self.blind_handle(hash);
        let Some(cipher) = self.inner.get(&handle)? else {
            return Ok(None);
        };
        self.cipher_bytes_read
            .fetch_add(cipher.len() as u64, Ordering::Relaxed);
        let pt = self
            .active_key
            .open(hash.as_bytes(), &cipher)
            .map_err(|e| -> StoreError { Box::new(e) })?;
        Ok(Some(Bytes::from(pt)))
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        let handle = self.blind_handle(&hash);
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        // SIV-style 128-bit nonce derived from `(index_key, epoch, seq, tree_hash, plaintext)`
        // so reopening a store within the same epoch can never reuse a keystream across distinct blocks.
        let mut nh = blake3::Hasher::new_keyed(&self.index_key);
        nh.update(&self.active_key.epoch.to_le_bytes());
        nh.update(&seq.to_le_bytes());
        nh.update(hash.as_bytes());
        nh.update(&bytes);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nh.finalize().as_bytes()[..16]);
        let cipher = self.active_key.seal(&nonce, hash.as_bytes(), &bytes);
        self.cipher_bytes_written
            .fetch_add(cipher.len() as u64, Ordering::Relaxed);
        self.inner.put(handle, Bytes::from(cipher))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.inner.contains(&self.blind_handle(hash))
    }
}

// ── 4. Celestia-Style Namespaced DA Framing & Epochal Batch Admission ────────

/// Celestia v0 29-byte namespace identifier (`19` leading zero bytes + `10` user ID bytes).
pub fn celestia_v0_namespace(use_class: &str) -> [u8; 29] {
    let mut ns = [0u8; 29];
    let digest = blake3::hash(format!("protoarc:da:ns:{use_class}").as_bytes());
    ns[19..29].copy_from_slice(&digest.as_bytes()[..10]);
    ns
}

/// 512-byte namespaced DA share (`29 B` namespace + `2 B` payload len + `481 B` encrypted body).
pub const DA_SHARE_BYTES: usize = 512;
pub const DA_SHARE_PAYLOAD_CAP: usize = DA_SHARE_BYTES - 31;

/// Consensus-anchored epoch Cut header posted to a namespaced DA layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochDaCutHeader {
    pub epoch: u64,
    pub admitted_clients: usize,
    pub cohort_salted_root: [u8; 32],
    pub class_share_roots: BTreeMap<String, ([u8; 29], [u8; 32], usize)>,
}

type StagedClientRow = (Vec<u8>, BTreeMap<String, Vec<u8>>);
type ClassClientItems = Vec<(Vec<u8>, Vec<u8>)>;

/// Encrypted namespaced DA blob store with binary Namespace Merkle Tree (`NMT`) commitments
/// and epochal batch admission blinding (`admit_epoch_cut`).
#[derive(Default)]
pub struct CelestiaNamespacedDaStore {
    pending: Vec<StagedClientRow>,
    committed_blobs: BTreeMap<(String, u64), Vec<Vec<u8>>>,
    shares_by_epoch: BTreeMap<(String, u64), Vec<[u8; DA_SHARE_BYTES]>>,
    cuts: Vec<EpochDaCutHeader>,
}

impl CelestiaNamespacedDaStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stage a new client's per-class plaintext blocks for the *next* epochal boundary.
    /// Staging never mutates visible cohort commitments mid-epoch.
    pub fn stage_client_for_next_epoch(
        &mut self,
        client_id: Vec<u8>,
        class_payloads: BTreeMap<String, Vec<u8>>,
    ) {
        self.pending.push((client_id, class_payloads));
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn committed_cuts(&self) -> &[EpochDaCutHeader] {
        &self.cuts
    }

    /// Admit all staged clients atomically at epoch boundary `epoch`, refusing admission
    /// if fewer than `min_anonymity_batch` clients are staged (preserving cohort-selection blinding).
    pub fn admit_epoch_cut(
        &mut self,
        owner_master_secret: &[u8; 32],
        epoch: u64,
        min_anonymity_batch: usize,
    ) -> Result<EpochDaCutHeader, SieveError> {
        if self.pending.len() < min_anonymity_batch {
            return Err(SieveError::BatchBelowAnonymityThreshold {
                pending: self.pending.len(),
                min_batch: min_anonymity_batch,
            });
        }
        let batch = std::mem::take(&mut self.pending);
        let admitted_clients = batch.len();
        let epoch_salt_key = EpochSaltKey::derive(owner_master_secret, epoch);

        // Build epoch-salted cohort root over admitted clients' pseudonymous commitments.
        let mut cohort_leaves = Vec::with_capacity(admitted_clients);
        let mut by_class: BTreeMap<String, ClassClientItems> = BTreeMap::new();
        for (idx, (client_id, payloads)) in batch.into_iter().enumerate() {
            let mut client_summary = Sha256::new();
            for (cls, pt) in payloads {
                client_summary.update(cls.as_bytes());
                client_summary.update(&pt);
                by_class
                    .entry(cls)
                    .or_default()
                    .push((client_id.clone(), pt));
            }
            cohort_leaves.push((vec![idx as u32], client_summary.finalize().to_vec()));
        }
        let cohort_salted_root =
            SaltedRecordTree::build(&epoch_salt_key, b"epoch-cohort", &cohort_leaves).root();

        let mut class_share_roots = BTreeMap::new();
        for (cls, items) in by_class {
            let ns = celestia_v0_namespace(&cls);
            let class_key = ClassEpochKey::derive(owner_master_secret, &cls, epoch);
            let mut cipher_blobs = Vec::with_capacity(items.len());
            let mut shares = Vec::new();
            for (seq, (client_id, pt)) in items.into_iter().enumerate() {
                let mut nonce = [0u8; 16];
                nonce[..8].copy_from_slice(&epoch.to_le_bytes());
                nonce[8..16].copy_from_slice(&(seq as u64).to_le_bytes());
                let ct = class_key.seal(&nonce, &client_id, &pt);
                for chunk in ct.chunks(DA_SHARE_PAYLOAD_CAP) {
                    let mut share = [0u8; DA_SHARE_BYTES];
                    share[..29].copy_from_slice(&ns);
                    share[29..31].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                    share[31..31 + chunk.len()].copy_from_slice(chunk);
                    shares.push(share);
                }
                cipher_blobs.push(ct);
            }
            let share_root = compute_namespaced_share_root(&ns, &shares);
            let n_shares = shares.len();
            self.committed_blobs
                .insert((cls.clone(), epoch), cipher_blobs);
            self.shares_by_epoch.insert((cls.clone(), epoch), shares);
            class_share_roots.insert(cls, (ns, share_root, n_shares));
        }

        let hdr = EpochDaCutHeader {
            epoch,
            admitted_clients,
            cohort_salted_root,
            class_share_roots,
        };
        self.cuts.push(hdr.clone());
        Ok(hdr)
    }

    /// Decrypt an entire `(use_class, epoch)` slice for a caller holding ONLY `key`.
    /// Fails with `AuthenticationFailed` if given a key for any other `use_class` or `epoch`.
    pub fn decrypt_class_epoch(
        &self,
        use_class: &str,
        epoch: u64,
        client_ids: &[Vec<u8>],
        key: &ClassEpochKey,
    ) -> Result<Vec<Vec<u8>>, SieveError> {
        let Some(blobs) = self.committed_blobs.get(&(use_class.to_string(), epoch)) else {
            return Err(SieveError::UnknownUseClass(use_class.to_string()));
        };
        if blobs.len() != client_ids.len() {
            return Err(SieveError::AuthenticationFailed);
        }
        let mut out = Vec::with_capacity(blobs.len());
        for (ct, cid) in blobs.iter().zip(client_ids.iter()) {
            out.push(key.open(cid, ct)?);
        }
        Ok(out)
    }
}

fn compute_namespaced_share_root(ns: &[u8; 29], shares: &[[u8; DA_SHARE_BYTES]]) -> [u8; 32] {
    if shares.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = shares
        .iter()
        .map(|s| {
            let mut h = Sha256::new();
            h.update(b"protoarc:da:share:leaf");
            h.update(ns);
            h.update(s);
            h.finalize().into()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let r = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let mut h = Sha256::new();
            h.update(b"protoarc:da:share:node");
            h.update(ns);
            h.update(pair[0]);
            h.update(r);
            next.push(h.finalize().into());
        }
        level = next;
    }
    level[0]
}

// ── 5. Witness-Budget Subtree Shredding (`<= max_witness_bytes` for Jolt) ────

/// Single bounded witness shard fitting strictly within a zkVM's `UntrustedAdvice` cap
/// (e.g. `<= 4,096 B` in stock Lattice Jolt Whiteout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessShard {
    pub shard_index: usize,
    /// `(key, full_entry_bytes, disclosed_entry_bytes)` within this shard.
    pub entries: Vec<(String, Vec<u8>, Vec<u8>)>,
    pub serialized_witness_bytes: usize,
    pub source_shard_root: [u8; 32],
    pub disclosed_shard_root: [u8; 32],
}

/// Complete rollup over `WitnessShard`s binding `(source_shard_roots, disclosed_shard_roots)`
/// to `(overall_source_root, overall_disclosed_root)` with a compact `< 4 KiB` stitch witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShreddedWitnessRollup {
    pub max_witness_bytes: usize,
    pub shards: Vec<WitnessShard>,
    pub overall_source_root: [u8; 32],
    pub overall_disclosed_root: [u8; 32],
}

pub fn hash_shard_entries<'a>(items: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SHARD_ROLLUP);
    h.update(b":leaf");
    for (k, v) in items {
        h.update((k.len() as u32).to_le_bytes());
        h.update(k.as_bytes());
        h.update((v.len() as u32).to_le_bytes());
        h.update(v);
    }
    h.finalize().into()
}

pub fn hash_rollup_roots(roots: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAG_SHARD_ROLLUP);
    h.update(b":spine");
    h.update((roots.len() as u32).to_le_bytes());
    for r in roots {
        h.update(r);
    }
    h.finalize().into()
}

/// Partition sorted `(key, full_bytes, disclosed_bytes)` entries (splitting any oversized
/// `bytes` payload along sub-chunk boundaries) so every shard's witness fits in `max_witness_bytes`.
pub fn shred_entries_by_witness_budget(
    entries: &[(String, Vec<u8>, Vec<u8>)],
    max_witness_bytes: usize,
) -> Result<ShreddedWitnessRollup, SieveError> {
    if max_witness_bytes < 256 {
        return Err(SieveError::InvalidWitnessBudget(max_witness_bytes));
    }
    let per_entry_overhead = 32usize;
    let payload_cap = max_witness_bytes.saturating_sub(96);

    // Pre-split any individual oversized entry along deterministic byte-chunk boundaries,
    // accounting for BOTH `full.len()` and `disc.len()` so neither witness overflows `max_witness_bytes`.
    let mut normalized: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
    for (k, full, disc) in entries {
        let entry_cost = k.len() + full.len() + disc.len() + per_entry_overhead;
        if entry_cost <= payload_cap {
            normalized.push((k.clone(), full.clone(), disc.clone()));
        } else {
            let step = (payload_cap.saturating_sub(k.len() + 12 + per_entry_overhead) / 2).max(32);
            let f_chunks: Vec<&[u8]> = if full.is_empty() {
                vec![&[]]
            } else {
                full.chunks(step).collect()
            };
            let d_chunks: Vec<&[u8]> = if disc.is_empty() {
                vec![&[]]
            } else {
                disc.chunks(step).collect()
            };
            let n_chunks = f_chunks.len().max(d_chunks.len());
            for cidx in 0..n_chunks {
                let fc = f_chunks.get(cidx).copied().unwrap_or(&[]).to_vec();
                let dc = d_chunks.get(cidx).copied().unwrap_or(&[]).to_vec();
                normalized.push((format!("{k}#chunk{cidx:04}"), fc, dc));
            }
        }
    }

    let mut shards = Vec::new();
    let mut cur_entries: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cur_bytes = 64usize;

    for item in normalized {
        let item_bytes = item.0.len() + item.1.len() + item.2.len() + per_entry_overhead;
        if !cur_entries.is_empty() && cur_bytes + item_bytes > max_witness_bytes {
            shards.push(finalize_shard(shards.len(), cur_entries, cur_bytes));
            cur_entries = Vec::new();
            cur_bytes = 64;
        }
        cur_bytes += item_bytes;
        cur_entries.push(item);
    }
    if !cur_entries.is_empty() {
        shards.push(finalize_shard(shards.len(), cur_entries, cur_bytes));
    }

    let src_roots: Vec<[u8; 32]> = shards.iter().map(|s| s.source_shard_root).collect();
    let dsc_roots: Vec<[u8; 32]> = shards.iter().map(|s| s.disclosed_shard_root).collect();
    Ok(ShreddedWitnessRollup {
        max_witness_bytes,
        shards,
        overall_source_root: hash_rollup_roots(&src_roots),
        overall_disclosed_root: hash_rollup_roots(&dsc_roots),
    })
}

fn finalize_shard(
    shard_index: usize,
    entries: Vec<(String, Vec<u8>, Vec<u8>)>,
    serialized_witness_bytes: usize,
) -> WitnessShard {
    let source_shard_root =
        hash_shard_entries(entries.iter().map(|(k, f, _)| (k.as_str(), f.as_slice())));
    let disclosed_shard_root =
        hash_shard_entries(entries.iter().map(|(k, _, d)| (k.as_str(), d.as_slice())));
    WitnessShard {
        shard_index,
        entries,
        serialized_witness_bytes,
        source_shard_root,
        disclosed_shard_root,
    }
}

pub fn verify_shredded_rollup(rollup: &ShreddedWitnessRollup) -> bool {
    if rollup.shards.is_empty() {
        return false;
    }
    for s in &rollup.shards {
        if s.serialized_witness_bytes > rollup.max_witness_bytes {
            return false;
        }
        let sr = hash_shard_entries(s.entries.iter().map(|(k, f, _)| (k.as_str(), f.as_slice())));
        let dr = hash_shard_entries(s.entries.iter().map(|(k, _, d)| (k.as_str(), d.as_slice())));
        if sr != s.source_shard_root || dr != s.disclosed_shard_root {
            return false;
        }
    }
    let src_roots: Vec<[u8; 32]> = rollup.shards.iter().map(|s| s.source_shard_root).collect();
    let dsc_roots: Vec<[u8; 32]> = rollup
        .shards
        .iter()
        .map(|s| s.disclosed_shard_root)
        .collect();
    hash_rollup_roots(&src_roots) == rollup.overall_source_root
        && hash_rollup_roots(&dsc_roots) == rollup.overall_disclosed_root
}

// ── 5. Policy-Agnostic Per-Plane Cuts & Cut-Bound Derived Indexes (`P1`) ─────

/// Case-supplied schema and pinned computation/extractor digest bound to a [`CutBoundDerivedIndex`].
/// Multiple active extractors coexist concurrently under distinct `computation_digest` values
/// over the same immutable source plane Cuts rather than overwriting a linear version counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DescriptorBinding {
    pub schema_digest: [u8; 32],
    pub computation_digest: [u8; 32],
}

/// Fine-grained validity basis of a derived index: positive membership, searched key/turn
/// intervals, negative-result intervals (where an insertion invalidates prior earliest/absence
/// findings), ordered `u64` ordinal intervals (decoupled from lexicographic string turn IDs so
/// ordinal `4` falls inside `[1, 10]` even when `"t_4" > "t_10"`), and whether coverage evidence
/// is complete after cold recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDependencyBasis {
    pub positive_keys: BTreeSet<String>,
    pub searched_ranges: Vec<(String, String)>,
    pub negative_ranges: Vec<(String, String)>,
    pub positive_ordinals: BTreeSet<u64>,
    pub searched_ordinal_ranges: Vec<(u64, u64)>,
    pub negative_ordinal_ranges: Vec<(u64, u64)>,
    pub coverage_complete: bool,
}

impl Default for IndexDependencyBasis {
    fn default() -> Self {
        Self {
            positive_keys: BTreeSet::new(),
            searched_ranges: Vec::new(),
            negative_ranges: Vec::new(),
            positive_ordinals: BTreeSet::new(),
            searched_ordinal_ranges: Vec::new(),
            negative_ordinal_ranges: Vec::new(),
            coverage_complete: true,
        }
    }
}

impl IndexDependencyBasis {
    /// Returns `true` if mutating string `key` inside `mutated_plane` can invalidate the derived value.
    pub fn invalidated_by_mutation(
        &self,
        mutated_plane: &str,
        key: &str,
        required_planes: &BTreeSet<String>,
    ) -> bool {
        if !required_planes.contains(mutated_plane) {
            return false;
        }
        if !self.coverage_complete || self.positive_keys.contains(key) {
            return true;
        }
        let in_ranges = |ranges: &[(String, String)]| {
            ranges
                .iter()
                .any(|(lo, hi)| key >= lo.as_str() && key <= hi.as_str())
        };
        in_ranges(&self.negative_ranges) || in_ranges(&self.searched_ranges)
    }

    /// Returns `true` if mutating ordered `ordinal` inside `mutated_plane` can invalidate the
    /// derived value, independent of stable string turn IDs.
    pub fn invalidated_by_ordinal_mutation(
        &self,
        mutated_plane: &str,
        ordinal: u64,
        required_planes: &BTreeSet<String>,
    ) -> bool {
        if !required_planes.contains(mutated_plane) {
            return false;
        }
        if !self.coverage_complete || self.positive_ordinals.contains(&ordinal) {
            return true;
        }
        let in_ranges = |ranges: &[(u64, u64)]| {
            ranges
                .iter()
                .any(|&(lo, hi)| ordinal >= lo && ordinal <= hi)
        };
        in_ranges(&self.negative_ordinal_ranges) || in_ranges(&self.searched_ordinal_ranges)
    }
}

/// Policy-agnostic derived index bound to independent per-plane source Cuts, a
/// [`DescriptorBinding`], and an [`IndexDependencyBasis`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutBoundDerivedIndex<V> {
    value: V,
    plane_cuts: BTreeMap<String, TreeHash>,
    binding: DescriptorBinding,
    required_planes: BTreeSet<String>,
    dependencies: IndexDependencyBasis,
}

impl<V> CutBoundDerivedIndex<V> {
    pub fn new(
        value: V,
        plane_cuts: BTreeMap<String, TreeHash>,
        binding: DescriptorBinding,
        required_planes: BTreeSet<String>,
        dependencies: IndexDependencyBasis,
    ) -> Result<Self, SieveError> {
        if required_planes.is_empty() {
            return Err(SieveError::EmptyAuthorization);
        }
        for p in &required_planes {
            if !plane_cuts.contains_key(p) {
                return Err(SieveError::UnknownUseClass(p.clone()));
            }
        }
        Ok(Self {
            value,
            plane_cuts,
            binding,
            required_planes,
            dependencies,
        })
    }

    pub fn plane_cuts(&self) -> &BTreeMap<String, TreeHash> {
        &self.plane_cuts
    }

    pub fn binding(&self) -> DescriptorBinding {
        self.binding
    }

    pub fn dependencies(&self) -> &IndexDependencyBasis {
        &self.dependencies
    }

    /// Incrementally advances `plane` from `expected_prev_cut` to `new_cut` without invalidating
    /// the cached value when every mutated key and ordered ordinal between the two Cuts is provably
    /// disjoint from this index's [`IndexDependencyBasis`].
    ///
    /// Returns `true` if `self.plane_cuts[plane]` is now `new_cut` and the cached value remains
    /// valid; returns `false` (leaving `self.plane_cuts` unchanged) if coverage is uncertain,
    /// `expected_prev_cut` does not match the recorded Cut, or any mutation intersects the basis.
    pub fn advance_plane_cut_if_disjoint(
        &mut self,
        plane: &str,
        expected_prev_cut: TreeHash,
        new_cut: TreeHash,
        mutated_keys: &[&str],
        mutated_ordinals: &[u64],
    ) -> bool {
        if self.plane_cuts.get(plane) == Some(&new_cut) && self.dependencies.coverage_complete {
            return true;
        }
        if !self.dependencies.coverage_complete
            || self.plane_cuts.get(plane) != Some(&expected_prev_cut)
        {
            return false;
        }
        if self.required_planes.contains(plane) {
            if mutated_keys.is_empty() && mutated_ordinals.is_empty() {
                return false;
            }
            for k in mutated_keys {
                if self
                    .dependencies
                    .invalidated_by_mutation(plane, k, &self.required_planes)
                {
                    return false;
                }
            }
            for &ord in mutated_ordinals {
                if self.dependencies.invalidated_by_ordinal_mutation(
                    plane,
                    ord,
                    &self.required_planes,
                ) {
                    return false;
                }
            }
        }
        self.plane_cuts.insert(plane.to_string(), new_cut);
        true
    }

    /// Re-checks recipient authorization on every delivery (including cached hits) and returns:
    /// - `Err(SieveError::EmptyAuthorization)` if `authorized_planes` is empty,
    /// - `Err(SieveError::UnauthorizedDelivery)` if `authorized_planes` lacks any required plane,
    /// - `Ok(Some(&self.value))` if binding, coverage, and all required plane Cuts match, or
    /// - `Ok(None)` when upstream Cuts/extractor changed or cold coverage is uncertain (signaling
    ///   fallback to full authorized recomputation).
    pub fn deliver_authorized(
        &self,
        current_plane_cuts: &BTreeMap<String, TreeHash>,
        expected_binding: DescriptorBinding,
        authorized_planes: &[&str],
    ) -> Result<Option<&V>, SieveError> {
        if authorized_planes.is_empty() {
            return Err(SieveError::EmptyAuthorization);
        }
        let granted: BTreeSet<&str> = authorized_planes.iter().copied().collect();
        for req in &self.required_planes {
            if !granted.contains(req.as_str()) {
                return Err(SieveError::UnauthorizedDelivery(req.clone()));
            }
        }
        if !self.dependencies.coverage_complete || self.binding != expected_binding {
            return Ok(None);
        }
        for req in &self.required_planes {
            if current_plane_cuts.get(req) != self.plane_cuts.get(req) {
                return Ok(None);
            }
        }
        Ok(Some(&self.value))
    }

    /// Mark coverage uncertain (e.g. partial cold recovery with missing range metadata),
    /// forcing `deliver_authorized` to fall back to full authorized recomputation.
    pub fn mark_coverage_uncertain(&mut self) {
        self.dependencies.coverage_complete = false;
    }

    /// Serialize cold recovery metadata + caller-encoded `value_bytes` (`"PCD1"` magic).
    pub fn to_cold_bytes(&self, value_bytes: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(160 + value_bytes.len());
        out.put_slice(b"PCD1");
        out.put_slice(&self.binding.schema_digest);
        out.put_slice(&self.binding.computation_digest);
        out.put_u8(u8::from(self.dependencies.coverage_complete));
        out.put_u16_le(self.plane_cuts.len() as u16);
        for (name, h) in &self.plane_cuts {
            out.put_u16_le(name.len() as u16);
            out.put_slice(name.as_bytes());
            out.put_u8(h.algorithm_id().as_u8());
            out.put_slice(h.as_bytes());
        }
        out.put_u16_le(self.required_planes.len() as u16);
        for req in &self.required_planes {
            out.put_u16_le(req.len() as u16);
            out.put_slice(req.as_bytes());
        }
        out.put_u32_le(self.dependencies.positive_keys.len() as u32);
        for k in &self.dependencies.positive_keys {
            out.put_u16_le(k.len() as u16);
            out.put_slice(k.as_bytes());
        }
        for ranges in [
            &self.dependencies.searched_ranges,
            &self.dependencies.negative_ranges,
        ] {
            out.put_u32_le(ranges.len() as u32);
            for (lo, hi) in ranges {
                out.put_u16_le(lo.len() as u16);
                out.put_slice(lo.as_bytes());
                out.put_u16_le(hi.len() as u16);
                out.put_slice(hi.as_bytes());
            }
        }
        out.put_u32_le(self.dependencies.positive_ordinals.len() as u32);
        for &ord in &self.dependencies.positive_ordinals {
            out.put_u64_le(ord);
        }
        for ord_ranges in [
            &self.dependencies.searched_ordinal_ranges,
            &self.dependencies.negative_ordinal_ranges,
        ] {
            out.put_u32_le(ord_ranges.len() as u32);
            for &(lo, hi) in ord_ranges {
                out.put_u64_le(lo);
                out.put_u64_le(hi);
            }
        }
        out.put_u32_le(value_bytes.len() as u32);
        out.put_slice(value_bytes);
        let tag = compute_pcd1_integrity_tag(&out);
        out.put_slice(&tag);
        out.to_vec()
    }

    /// Recover a [`CutBoundDerivedIndex`] from `"PCD1"` cold bytes, validating the 8-byte
    /// BLAKE3 integrity trailer and bounding every allocation against remaining payload bytes.
    pub fn from_cold_bytes(
        raw: &[u8],
        decode_val: impl FnOnce(&[u8]) -> Option<V>,
    ) -> Result<Self, SieveError> {
        if raw.len() < 12 {
            return Err(SieveError::CorruptColdIndex);
        }
        let (body, got_tag) = raw.split_at(raw.len() - 8);
        let expected_tag = compute_pcd1_integrity_tag(body);
        let mut diff_bits = 0u8;
        for (&a, &b) in got_tag.iter().zip(expected_tag.iter()) {
            diff_bits |= a ^ b;
        }
        if diff_bits != 0 {
            return Err(SieveError::CorruptColdIndex);
        }

        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], SieveError> {
            let end = pos.checked_add(n).ok_or(SieveError::CorruptColdIndex)?;
            if end > body.len() {
                return Err(SieveError::CorruptColdIndex);
            }
            let s = &body[*pos..end];
            *pos = end;
            Ok(s)
        };
        let take_u16 = |pos: &mut usize| -> Result<usize, SieveError> {
            let b = take(pos, 2)?;
            Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
        };
        let take_u32 = |pos: &mut usize| -> Result<usize, SieveError> {
            let b = take(pos, 4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        };
        let take_u64 = |pos: &mut usize| -> Result<u64, SieveError> {
            let b = take(pos, 8)?;
            Ok(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        };
        let take_str = |pos: &mut usize| -> Result<String, SieveError> {
            let len = take_u16(pos)?;
            let b = take(pos, len)?;
            std::str::from_utf8(b)
                .map(str::to_string)
                .map_err(|_| SieveError::CorruptColdIndex)
        };

        if take(&mut pos, 4)? != b"PCD1" {
            return Err(SieveError::CorruptColdIndex);
        }
        let mut schema_digest = [0u8; 32];
        schema_digest.copy_from_slice(take(&mut pos, 32)?);
        let mut computation_digest = [0u8; 32];
        computation_digest.copy_from_slice(take(&mut pos, 32)?);
        let cov_b = take(&mut pos, 1)?[0];
        let coverage_complete = cov_b == 1;

        let n_cuts = take_u16(&mut pos)?;
        if n_cuts > body.len().saturating_sub(pos) / 35 {
            return Err(SieveError::CorruptColdIndex);
        }
        let mut plane_cuts = BTreeMap::new();
        for _ in 0..n_cuts {
            let name = take_str(&mut pos)?;
            let alg_byte = take(&mut pos, 1)?[0];
            let mut dig = [0u8; 32];
            dig.copy_from_slice(take(&mut pos, 32)?);
            let alg = protoarc_rule::AlgorithmId::from_u8(alg_byte)
                .map_err(|_| SieveError::CorruptColdIndex)?;
            let th = TreeHash::with_algorithm_id(alg, dig);
            plane_cuts.insert(name, th);
        }
        let n_req = take_u16(&mut pos)?;
        if n_req > body.len().saturating_sub(pos) / 2 {
            return Err(SieveError::CorruptColdIndex);
        }
        let mut required_planes = BTreeSet::new();
        for _ in 0..n_req {
            required_planes.insert(take_str(&mut pos)?);
        }
        let n_pos = take_u32(&mut pos)?;
        if n_pos > body.len().saturating_sub(pos) / 2 {
            return Err(SieveError::CorruptColdIndex);
        }
        let mut positive_keys = BTreeSet::new();
        for _ in 0..n_pos {
            positive_keys.insert(take_str(&mut pos)?);
        }
        let read_ranges = |pos: &mut usize| -> Result<Vec<(String, String)>, SieveError> {
            let n = take_u32(pos)?;
            if n > body.len().saturating_sub(*pos) / 4 {
                return Err(SieveError::CorruptColdIndex);
            }
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                let lo = take_str(pos)?;
                let hi = take_str(pos)?;
                out.push((lo, hi));
            }
            Ok(out)
        };
        let searched_ranges = read_ranges(&mut pos)?;
        let negative_ranges = read_ranges(&mut pos)?;
        let n_pos_ord = take_u32(&mut pos)?;
        if n_pos_ord > body.len().saturating_sub(pos) / 8 {
            return Err(SieveError::CorruptColdIndex);
        }
        let mut positive_ordinals = BTreeSet::new();
        for _ in 0..n_pos_ord {
            positive_ordinals.insert(take_u64(&mut pos)?);
        }
        let read_ord_ranges = |pos: &mut usize| -> Result<Vec<(u64, u64)>, SieveError> {
            let n = take_u32(pos)?;
            if n > body.len().saturating_sub(*pos) / 16 {
                return Err(SieveError::CorruptColdIndex);
            }
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                let lo = take_u64(pos)?;
                let hi = take_u64(pos)?;
                out.push((lo, hi));
            }
            Ok(out)
        };
        let searched_ordinal_ranges = read_ord_ranges(&mut pos)?;
        let negative_ordinal_ranges = read_ord_ranges(&mut pos)?;
        let vlen_b = take(&mut pos, 4)?;
        let vlen = u32::from_le_bytes([vlen_b[0], vlen_b[1], vlen_b[2], vlen_b[3]]) as usize;
        let vbytes = take(&mut pos, vlen)?;
        if pos != body.len() {
            return Err(SieveError::CorruptColdIndex);
        }
        let value = decode_val(vbytes).ok_or(SieveError::CorruptColdIndex)?;
        Self::new(
            value,
            plane_cuts,
            DescriptorBinding {
                schema_digest,
                computation_digest,
            },
            required_planes,
            IndexDependencyBasis {
                positive_keys,
                searched_ranges,
                negative_ranges,
                positive_ordinals,
                searched_ordinal_ranges,
                negative_ordinal_ranges,
                coverage_complete,
            },
        )
    }
}

fn compute_pcd1_integrity_tag(body: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_derive_key("protoarc:v041:pcd1-integrity");
    h.update(body);
    let full = h.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full.as_bytes()[..8]);
    tag
}

#[cfg(test)]
mod v041_sieve_tests {
    use super::*;

    #[test]
    fn pcd1_rejects_forged_u32_max_length_without_oom() {
        let mut cuts = BTreeMap::new();
        cuts.insert("journal".to_string(), TreeHash::sha256([0x11; 32]));
        let mut req = BTreeSet::new();
        req.insert("journal".to_string());
        let idx = CutBoundDerivedIndex::new(
            vec![1u8, 2, 3],
            cuts,
            DescriptorBinding {
                schema_digest: [0x22; 32],
                computation_digest: [0x33; 32],
            },
            req,
            IndexDependencyBasis::default(),
        )
        .unwrap();

        let valid = idx.to_cold_bytes(&[1, 2, 3]);
        let mut bomb_body = valid[..valid.len() - 8].to_vec();
        // Overwrite `n_pos` (`0u32` at offset 124) with `u32::MAX` and recompute a valid trailer:
        bomb_body[124..128].copy_from_slice(&u32::MAX.to_le_bytes());
        let tag = compute_pcd1_integrity_tag(&bomb_body);
        bomb_body.extend_from_slice(&tag);
        assert!(matches!(
            CutBoundDerivedIndex::<Vec<u8>>::from_cold_bytes(&bomb_body, |b| Some(b.to_vec())),
            Err(SieveError::CorruptColdIndex)
        ));
    }
}
