// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.0 two-provider conformance suite (`MemProvider` + `ProtectedSlabProvider`).
//!
//! Uses the shared [`protoarc_tree::conformance`] harness so external `StorageProvider` crates
//! (such as `protoarc-store-redb` or custom Qune database backends) verify the exact same
//! invariants.

use protoarc_tree::conformance::{
    ConformanceHarness, build_sample_arc, run_storage_provider_conformance,
};
use protoarc_tree::{
    BlockReader, BlockStoreBridge, BlockWriter, BorrowedBlock, ChunkTreeConfig, HasherAlg,
    MemProvider, MemStore, Sha256Alg, StorageProvider, StoreError, TreeHash, VerifyMode,
    provisional_chunk_config,
};

struct MemHarness;

impl ConformanceHarness for MemHarness {
    type Provider = MemProvider;

    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError> {
        Ok(MemProvider::with_verify_mode(verify))
    }

    fn crash_and_reopen(
        &mut self,
        provider: Self::Provider,
        verify: VerifyMode,
    ) -> Result<Self::Provider, StoreError> {
        provider.simulate_crash_reopen(verify)
    }

    fn corrupt_block(&mut self, provider: &Self::Provider, hash: TreeHash) {
        let orig = provider
            .snapshot()
            .expect("snapshot")
            .get(&hash)
            .expect("get")
            .expect("block present");
        let mut bad = orig.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        provider.corrupt_block_for_test(hash, bytes::Bytes::from(bad));
    }
}

#[cfg(feature = "mmap-protected-slab")]
struct SealedHarness {
    dir: std::path::PathBuf,
    _guard: TempDirGuard,
}

#[cfg(feature = "mmap-protected-slab")]
struct TempDirGuard(std::path::PathBuf);

#[cfg(feature = "mmap-protected-slab")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "mmap-protected-slab")]
impl SealedHarness {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "protoarc-05-conformance-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self {
            dir: dir.clone(),
            _guard: TempDirGuard(dir),
        }
    }
}

#[cfg(feature = "mmap-protected-slab")]
impl ConformanceHarness for SealedHarness {
    type Provider = protoarc_tree::ProtectedSlabProvider;

    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError> {
        protoarc_tree::ProtectedSlabProvider::open_with(
            &self.dir,
            protoarc_tree::MmapProtectedSlabOptions {
                small_slab_capacity: 64 * 1024,
                backing: protoarc_tree::SlabBacking::File,
            },
            verify,
        )
    }

    fn crash_and_reopen(
        &mut self,
        provider: Self::Provider,
        verify: VerifyMode,
    ) -> Result<Self::Provider, StoreError> {
        drop(provider);
        self.open(verify)
    }

    fn corrupt_block(&mut self, provider: &Self::Provider, hash: TreeHash) {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::PermissionsExt;

        // Seal any WAL-resident small chunks into a physical `.bin` slab before flipping a byte.
        provider.sync().expect("seal active slab");
        let loc = provider
            .protected_slab()
            .location(&hash)
            .expect("location")
            .expect("block sealed in slab");
        let bin_path = self
            .dir
            .join("slabs")
            .join(format!("{:016x}.bin", loc.slab_id));

        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let mut bytes = std::fs::read(&bin_path).expect("read slab");
        let target_idx = loc.offset + loc.len - 1;
        bytes[target_idx] ^= 0xFF;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&bin_path)
            .expect("open slab rw");
        f.seek(SeekFrom::Start(target_idx as u64)).expect("seek");
        f.write_all(&[bytes[target_idx]]).expect("write");
        f.sync_all().expect("sync");
        drop(f);
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 0444");
    }
}

#[test]
fn fail_closed_try_retain_and_v04_root_compat_lock() {
    let mem = MemStore::new();
    let hash = Sha256Alg::new().hash_parts(&[b"hello"]);
    mem.put_borrowed(BorrowedBlock::new(hash, b"hello"))
        .expect("put");
    let writer: &dyn BlockWriter = &mem;
    assert!(!writer.try_retain(&hash).expect("try_retain"));

    let bridged = BlockStoreBridge(mem);
    let bridged_writer: &dyn BlockWriter = &bridged;
    assert!(
        !bridged_writer
            .try_retain(&hash)
            .expect("bridged try_retain")
    );

    assert_eq!(
        provisional_chunk_config(),
        ChunkTreeConfig {
            inline_bytes_threshold: 256,
            chunk_size: 4096,
            arity: 4,
        }
    );
    let arc_inline = build_sample_arc(1, 256);
    let arc_chunked = build_sample_arc(1, 300);
    let s1 = MemStore::new();
    let s2 = MemStore::new();
    arc_inline.dehydrate(&s1).expect("dehydrate inline");
    arc_chunked.dehydrate(&s2).expect("dehydrate chunked");
    assert_eq!(s1.len(), 2);
    assert_eq!(s2.len(), 4);
}

#[test]
fn mem_provider_conformance_suite() {
    run_storage_provider_conformance(|_| MemHarness);
}

#[cfg(feature = "mmap-protected-slab")]
#[test]
fn sealed_provider_conformance_suite() {
    use protoarc_tree::{
        BorrowedBlockReader, PublishedManifest, SyncMode, WriteTransaction, dehydrate_into_tx,
    };

    run_storage_provider_conformance(SealedHarness::new);

    // Verify ProtectedSlabProvider serves synced blocks zero-copy via FrozenLeaf (`ProtectedSlabGuard::Protected`).
    let mut h = SealedHarness::new("zerocopy");
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let arc = build_sample_arc(7, 512);
    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let root = dehydrate_into_tx(&arc, &Sha256Alg::new(), &snap0, &mut tx).expect("dehydrate");
    drop(snap0);
    tx.publish_manifest(
        "zc/head",
        &PublishedManifest::new(1, "zc/1", vec![root], b"zc".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");
    provider.sync().expect("seal active slab");
    let snap = provider.snapshot().expect("snap");
    let guard = snap
        .get_borrowed(&root)
        .expect("get_borrowed")
        .expect("present");
    assert!(matches!(
        guard,
        protoarc_tree::ProtectedSlabGuard::Protected(_)
    ));
}

#[cfg(feature = "mmap-protected-slab")]
#[test]
fn projected_manifest_export_to_sealed_slab_omits_hidden_subtrees() {
    use std::collections::BTreeMap;

    use protoarc_tree::{
        BlockReader, Bytes, DecodeOptions, FieldKind, FieldKindTable, FieldPath, FieldValue, Mask,
        MemProvider, PathStep, ProjectedRootSpec, ProtoArc, PublishedManifest, ReaderAsBlockStore,
        RedactionMode, Scalar, ScalarKind, SnapshotView, StorageProvider, SyncMode, ValueKind,
        WriteTransaction, dehydrate_into_tx, export_projected_manifest, hash_bytes_leaf,
    };

    let src = MemProvider::new();
    let private_blob = vec![0xABu8; 2048];
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(42)));
    // 2 KiB private blob (> 256 B inline threshold -> stored as separate CAS chunks).
    fields.insert(2, FieldValue::Bytes(Bytes::from(private_blob.clone())));
    let arc = ProtoArc::new(RedactionMode::PlainHash, fields, Vec::new());

    let snap0 = src.snapshot().expect("src snap0");
    let mut tx = src.begin_write().expect("src begin_write");
    let full_root = dehydrate_into_tx(&arc, &Sha256Alg::new(), &snap0, &mut tx).expect("dehydrate");
    drop(snap0);
    tx.publish_manifest(
        "full/head",
        &PublishedManifest::new(1, "full/1", vec![full_root], b"full".as_slice()),
    )
    .expect("publish full");
    tx.commit(SyncMode::Synced).expect("commit full");

    let private_blob_hash = hash_bytes_leaf(&private_blob);
    {
        let full_src_snap = src.snapshot().expect("src snap");
        assert!(
            full_src_snap
                .contains(&private_blob_hash)
                .expect("contains"),
            "expected private 2 KiB blob chunk in source provider"
        );
    }

    let mut kinds = FieldKindTable::new();
    let root_msg = kinds.root();
    kinds
        .field(
            root_msg,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .expect("field 1")
        .field(root_msg, 2, FieldKind::Singular(ValueKind::Bytes))
        .expect("field 2");
    let mask = Mask::selecting(vec![FieldPath::new(vec![PathStep::field(1)])]);

    let mut dst_harness = SealedHarness::new("projected-slab");
    let dst = dst_harness
        .open(VerifyMode::TrustedMetadata)
        .expect("open dst sealed");
    let report = export_projected_manifest(
        &src,
        &dst,
        "sandbox/view",
        1,
        "sandbox/1",
        Bytes::from_static(b"projected"),
        &[ProjectedRootSpec {
            root: full_root,
            redaction_mode: RedactionMode::PlainHash,
            mask: &mask,
            kinds: &kinds,
        }],
        &Sha256Alg::new(),
        &DecodeOptions::default(),
        SyncMode::Synced,
    )
    .expect("export_projected_manifest");
    dst.sync().expect("seal projected slab");
    assert_eq!(report.projected_roots.len(), 1);
    let proj_root = report.projected_roots[0];

    // Reopen sealed slab and verify: public field readable, private chunk absent, empty outbox.
    drop(dst);
    let reopened = dst_harness
        .open(VerifyMode::TrustedMetadata)
        .expect("reopen dst sealed");
    let snap = reopened.snapshot().expect("reopened snap");
    let manifest = snap
        .get_manifest("sandbox/view")
        .expect("get_manifest")
        .expect("manifest present");
    assert!(manifest.delivery_roots.is_empty());
    assert_eq!(manifest.pinned_roots, vec![proj_root]);
    assert!(
        !snap.contains(&private_blob_hash).expect("contains"),
        "hidden field chunk {private_blob_hash} must not leak into projected sealed slab"
    );

    let reader_store = ReaderAsBlockStore(&snap);
    let hydrated = ProtoArc::from_cold(proj_root, &reader_store, RedactionMode::PlainHash)
        .expect("from_cold")
        .hydrate_path(&FieldPath::new(vec![PathStep::field(1)]), &reader_store)
        .expect("hydrate field 1");
    assert_eq!(
        hydrated.root().fields().get(&1),
        Some(&FieldValue::Scalar(Scalar::Uint64(42)))
    );
}

#[test]
fn memory_branch_uses_the_snapshot_and_isolates_writes() {
    use protoarc_tree::{SyncMode, WriteTransaction};
    fn put(provider: &MemProvider, data: &[u8]) -> TreeHash {
        let hash = Sha256Alg::new().hash_parts(&[data]);
        let mut tx = provider.begin_write().unwrap();
        tx.put_block(BorrowedBlock::new(hash, data)).unwrap();
        tx.commit(SyncMode::Buffered).unwrap();
        hash
    }
    let parent = MemProvider::new();
    let first = put(&parent, b"first");
    let basis = parent.snapshot().unwrap();
    let payload = basis.get(&first).unwrap().unwrap();
    let sibling_view = parent.snapshot().unwrap();
    let child = basis.fork_blocks();
    // Sharing the index root shares the exact underlying Bytes buffer across snapshots and forks.
    assert_eq!(
        sibling_view.get(&first).unwrap().unwrap().as_ptr(),
        payload.as_ptr()
    );
    assert_eq!(
        child
            .snapshot()
            .unwrap()
            .get(&first)
            .unwrap()
            .unwrap()
            .as_ptr(),
        payload.as_ptr()
    );
    drop(sibling_view);
    let later = put(&parent, b"later");
    let other = put(&child, b"other");
    assert!(!basis.contains(&later).unwrap());
    assert!(!child.snapshot().unwrap().contains(&later).unwrap());
    assert!(!parent.snapshot().unwrap().contains(&other).unwrap());
    assert!(!basis.contains(&other).unwrap());
    drop(parent);
    drop(basis);
    let view = child.snapshot().unwrap();
    assert!(view.contains(&first).unwrap());
    assert!(view.contains(&other).unwrap());
}

#[test]
fn fork_reopens_at_snapshot_with_edges_until_child_syncs() {
    use protoarc_tree::provider::{ReclaimOptions, SyncMode, WriteTransaction};
    let parent = MemProvider::new();
    let root = Sha256Alg::new().hash_parts(&[b"root"]);
    let leaf = Sha256Alg::new().hash_parts(&[b"leaf"]);
    let later = Sha256Alg::new().hash_parts(&[b"later"]);
    let mut tx = parent.begin_write().unwrap();
    tx.put_block(BorrowedBlock::new(leaf, b"leaf")).unwrap();
    tx.put_block(BorrowedBlock::new(root, b"root").with_children(&[leaf]))
        .unwrap();
    tx.commit(SyncMode::Buffered).unwrap();
    let child = parent.snapshot().unwrap().fork_blocks();
    let mut tx = child.begin_write().unwrap();
    tx.put_block(BorrowedBlock::new(later, b"later")).unwrap();
    tx.commit(SyncMode::Buffered).unwrap();

    let crash = |p: &MemProvider| {
        p.simulate_crash_reopen(VerifyMode::TrustedMetadata)
            .unwrap()
    };
    assert!(!crash(&parent).snapshot().unwrap().contains(&root).unwrap());
    let reopened = crash(&child);
    assert!(reopened.snapshot().unwrap().contains(&root).unwrap());
    assert!(!reopened.snapshot().unwrap().contains(&later).unwrap());
    reopened
        .reclaim_unreachable(ReclaimOptions {
            extra_retained_roots: vec![root],
            ..Default::default()
        })
        .unwrap();
    assert!(reopened.snapshot().unwrap().contains(&leaf).unwrap());
    child.sync().unwrap();
    assert!(crash(&child).snapshot().unwrap().contains(&later).unwrap());
}
