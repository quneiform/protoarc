// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    BlockKind, ByteRange, ByteSink, FieldPath, HasherAlg, MapKey, MapScheme, PathStep,
    RedactionMode, Sha256Alg, VecSink, varint,
};
use protoarc_tree::arena::{CasArena, CasArenaConfig, CasError};
use protoarc_tree::exposure::check_cross_cut_differencing;
use protoarc_tree::functor::IncrementalMapFold;
use protoarc_tree::hydration::hydrate_region;
use protoarc_tree::mask_tree::{CommittedMaskTreeMeta, RegionMask};
use protoarc_tree::provider::{MemProvider, StorageProvider};
use protoarc_tree::{
    ArcError, BlockStore, ColdRef, DecodeOptions, FieldValue, MemStore, MerkleMap, ProtoArc,
    ProtoDraft, ProtoNode, Scalar,
};

/// P0-2: `IncrementalMapFold` must fail closed (`ArcError::ColdNode`) on cold `MerkleMap`s
/// rather than silently returning `0`.
#[test]
fn incremental_map_fold_fails_closed_on_cold_merkle_map() {
    let mut entries = BTreeMap::new();
    for i in 0..24u64 {
        entries.insert(MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(10)));
    }
    let mm = MerkleMap::from_entries(entries).expect("build MerkleMap");
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
    let node = ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 16 },
        fields,
        Vec::new(),
    );
    let hot_arc = ProtoArc::from_node(Arc::new(node));

    let store = MemStore::new();
    let root_h = hot_arc.dehydrate(&store).expect("dehydrate");

    // Reconstruct a root node whose MerkleMap is cold (`ColdRoot`) by loading only the top block.
    let opts = DecodeOptions {
        map_scheme: MapScheme::Radix16V1 { threshold: 16 },
        ..DecodeOptions::untrusted()
    };
    let cold_arc =
        ProtoArc::from_cold_with(root_h, &store, &opts, RedactionMode::None).expect("from_cold");

    let full_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::wildcard(1)]));
    let err = IncrementalMapFold::compute_initial(&cold_arc, 1, &full_mask, |_k, v, _r| match v {
        FieldValue::Scalar(Scalar::Uint64(n)) => *n as i64,
        _ => 0,
    });
    assert!(
        matches!(err, Err(ArcError::ColdNode(_))),
        "expected ColdNode on wildcard fold over cold MerkleMap, got {err:?}"
    );

    let key_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, MapKey::Uint(3))]));
    let err_key =
        IncrementalMapFold::compute_initial(&cold_arc, 1, &key_mask, |_k, v, _r| match v {
            FieldValue::Scalar(Scalar::Uint64(n)) => *n as i64,
            _ => 0,
        });
    assert!(
        matches!(err_key, Err(ArcError::ColdNode(_))),
        "expected ColdNode on explicit-key fold over cold MerkleMap, got {err_key:?}"
    );

    let err_delta = IncrementalMapFold::apply_delta(
        &240i64,
        &cold_arc,
        &hot_arc,
        1,
        &full_mask,
        &[MapKey::Uint(3)],
        |_k, v, _r| match v {
            FieldValue::Scalar(Scalar::Uint64(n)) => *n as i64,
            _ => 0,
        },
    );
    assert!(
        matches!(err_delta, Err(ArcError::ColdNode(_))),
        "expected ColdNode on apply_delta over cold MerkleMap, got {err_delta:?}"
    );
}

/// P0-3: `RegionMask` widened to `i32` handles depth >= 9 symmetric differences / alternating
/// exclusions (where Möbius weights grow as `(-2)^(m-1)`, reaching `+256` at depth 9 and `-512`
/// at depth 10, which wrapped `i8` to `0`!) without overflow, and round-trips through
/// `CommittedMaskTree`.
#[test]
fn region_mask_deep_mobius_weights_exceed_i8_without_overflow() {
    let depth = 10usize;
    let mut region = RegionMask::empty();
    for special in 0..depth {
        let mut steps = Vec::with_capacity(depth);
        for lvl in 0..depth {
            if lvl == special {
                steps.push(PathStep::key(1, MapKey::Uint(1)));
            } else {
                steps.push(PathStep::wildcard(1));
            }
        }
        region = region.symmetric_difference(&RegionMask::from_path(&FieldPath::new(steps)));
    }

    // At `(1u, ..., 1u)` (all 10 predicates true -> even count 10 -> XOR is false = 0!):
    // Under old `i8`, `(-2)^8 = +256` wrapped to `0` and corrupted `effective_at`!
    let all_ones = FieldPath::new(vec![PathStep::key(1, MapKey::Uint(1)); depth]);
    assert!(!region.contains(&all_ones));
    assert_eq!(region.as_mask_tree().effective_at(&all_ones), 0);

    // At 9 ones + 1 two (odd count 9 -> XOR is true = 1!):
    let mut nine_ones = vec![PathStep::key(1, MapKey::Uint(1)); depth];
    nine_ones[depth - 1] = PathStep::key(1, MapKey::Uint(2));
    let nine_ones_path = FieldPath::new(nine_ones);
    assert!(region.contains(&nine_ones_path));
    assert_eq!(region.as_mask_tree().effective_at(&nine_ones_path), 1);

    let all_twos = FieldPath::new(vec![PathStep::key(1, MapKey::Uint(2)); depth]);
    assert!(!region.contains(&all_twos));
    assert_eq!(region.as_mask_tree().effective_at(&all_twos), 0);

    let mut max_abs_weight = 0i32;
    region.as_mask_tree().visit_annotations(|w| {
        max_abs_weight = max_abs_weight.max(w.abs());
    });
    assert_eq!(
        max_abs_weight, 512,
        "expected exact (-2)^9 = -512 Möbius weight"
    );

    let meta = CommittedMaskTreeMeta::default();
    let committed = region.to_proto_arc(&meta);
    let (decoded, _) = RegionMask::from_proto_arc(&committed).expect("decode deep RegionMask");
    assert_eq!(decoded, region);
}

/// P0-4: `check_cross_cut_differencing` must not fail open (`differencing_risk = false`) when
/// `input_mask` contains Möbius exclusions (such as byte-range or sub-field exclusions).
#[test]
fn cross_cut_differencing_detects_risk_under_exclusion_masks() {
    let sha = Sha256Alg::new();
    let mut f1 = BTreeMap::new();
    f1.insert(1, FieldValue::Bytes(Bytes::from(vec![0xAA; 256])));
    f1.insert(2, FieldValue::Scalar(Scalar::Uint64(1)));
    let cut1 = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        f1,
        Vec::new(),
    )));

    let mut draft = ProtoDraft::new(cut1.root());
    draft
        .set_field(1, FieldValue::Bytes(Bytes::from(vec![0xBB; 256])))
        .unwrap();
    let cut2 = cut1.fork(&draft.finish()).unwrap();

    let whole_f1 = RegionMask::from_path(&FieldPath::new(vec![PathStep::field(1)]));
    let excl_slice = RegionMask::from_path(&FieldPath::new(vec![PathStep::byte_range(
        1,
        ByteRange::bounded(64, 128),
    )]));
    let mask_with_exclusion = whole_f1.difference(&excl_slice);
    assert!(mask_with_exclusion.positive_paths().is_none());

    let report =
        check_cross_cut_differencing(&cut1, &cut2, &mask_with_exclusion, 5, &sha).expect("diff");
    assert!(!report.exposed_delta_region.is_empty());
    assert!(
        report.differencing_risk,
        "differencing risk must be flagged even when mask contains Möbius exclusions"
    );
    assert_eq!(report.exposed_delta_paths.len(), 1);
}

/// P0-5: `load_chunk_tree` rejects zero-byte leaf DAG amplification under `DecodeOptions::untrusted()`.
#[test]
fn untrusted_chunk_tree_rejects_zero_byte_dag_amplification() {
    let sha = Sha256Alg::new();
    let store = MemStore::new();

    let mut leaf_sink = VecSink(Vec::new());
    leaf_sink.write(BlockKind::ByteChunkLeaf.magic()).unwrap();
    varint::write_varint_u64(0, &mut leaf_sink).unwrap();
    let leaf_h = sha.hash_chunk_leaf(false, &[]);
    store.put(leaf_h, bytes::Bytes::from(leaf_sink.0)).unwrap();

    let mut cur_h = leaf_h;
    for _ in 0..4 {
        let children = vec![cur_h; 64];
        let mut node_sink = VecSink(Vec::new());
        node_sink.write(BlockKind::ByteChunkNode.magic()).unwrap();
        varint::write_varint_u64(children.len() as u64, &mut node_sink).unwrap();
        for c in &children {
            node_sink.write(c.as_bytes()).unwrap();
        }
        let nh = sha.hash_chunk_node(false, &children);
        store.put(nh, bytes::Bytes::from(node_sink.0)).unwrap();
        cur_h = nh;
    }

    let declared_total = 16usize;
    let mut root_sink = VecSink(Vec::new());
    root_sink.write(BlockKind::ByteChunkRoot.magic()).unwrap();
    varint::write_varint_u64(declared_total as u64, &mut root_sink).unwrap();
    root_sink.write(cur_h.as_bytes()).unwrap();
    let chunk_root_h = sha.hash_chunk_root(false, declared_total, cur_h);
    store
        .put(chunk_root_h, bytes::Bytes::from(root_sink.0))
        .unwrap();

    let mut malicious_fields = BTreeMap::new();
    malicious_fields.insert(1, FieldValue::ColdBytes(ColdRef::single(chunk_root_h)));
    let malicious_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        malicious_fields,
        Vec::new(),
    )));
    let err = hydrate_region(&malicious_arc, &RegionMask::all(), &store);
    assert!(
        matches!(err, Err(ArcError::DecodeBlock(_))),
        "expected immediate DecodeBlock rejection of zero-byte DAG, got {err:?}"
    );
}

/// P0-6: `SlabBacking::default()` uses OS-evictable `File` backing everywhere, and `CasArena`
/// tracks live `EpochScope` forks + blocks post-close writes with `CasError::EpochClosed`.
#[test]
fn slab_default_backing_and_cas_arena_closed_epoch_guard() {
    #[cfg(feature = "mmap-protected-slab")]
    assert_eq!(
        protoarc_tree::SlabBacking::default(),
        protoarc_tree::SlabBacking::File
    );

    let sha = Sha256Alg::new();
    let provider = MemProvider::new();
    let snap = Arc::new(provider.snapshot().unwrap());
    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));

    let epoch = arena.begin_epoch();
    assert_eq!(epoch.live_fork_count(), 0);
    let mut fork = epoch.open_fork(Arc::clone(&snap));
    assert_eq!(epoch.live_fork_count(), 1);

    // `finish_strict` rejects closing while `fork2` is still alive.
    let epoch2 = arena.begin_epoch();
    let fork2 = epoch2.open_fork(Arc::clone(&snap));
    assert!(matches!(
        epoch2.finish_strict(),
        Err(CasError::EpochBusy(_))
    ));
    drop(fork2);

    // Standard `finish()` bulk-reclaims in O(slabs) and prevents subsequent writes on `fork`!
    epoch.finish().expect("bulk finish");
    let leaf_h = sha.hash_parts(&[b"orphan-after-close"]);
    let res = fork.put_block_bottom_up(leaf_h, b"orphan-after-close", &[]);
    assert!(
        matches!(res, Err(CasError::EpochClosed(_))),
        "expected EpochClosed on post-finish write, got {res:?}"
    );
}
