// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A format v3 reader refuses every format v2 block kind by its magic,
//! naming the version.
//!
//! The blocks below are format v2 bytes, checked in before the v3 change. They were written
//! by an earlier format-v2 revision from one tree, dehydrated into a `MemStore` with
//! `ChunkTreeConfig { inline_bytes_threshold: 8, chunk_size: 4, arity: 2 }`:
//! a bucket node whose field 1 is a message `{ 1: int32 7, 2: bytes "0123456789" }`, the
//! 10-byte value making a two-level byte chunk tree.

use protoarc_rule::{BlockKind, RuleError};
use protoarc_tree::{
    ArcError, BlockStore, ChunkReader, ChunkTreeConfig, ColdView, DecodeOptions, MemStore,
    ProtoArc, RedactionMode, TreeDesc, TreeHash, ViewError, decode_node_block,
};

/// (magic, block kind, hash, stored block hex) for each v2 block kind.
const V2_BLOCKS: &[(&str, &str, &str, &str)] = &[
    (
        "PABB",
        "bucket",
        "036a291ecacea02f649c1ec8427268918de96ee590382145206fdf5006043529",
        "5041424201010d5d2be1424b7201718894552cfe45b6dab2b57db0396050940d5d3f7f6d35d23400",
    ),
    (
        "PAB3",
        "message",
        "5d2be1424b7201718894552cfe45b6dab2b57db0396050940d5d3f7f6d35d234",
        "5041423302010207000000020ad3a15250aa4f96dfc70b386f007a51357667168f231ce3a5d5a330daafaaed0600",
    ),
    (
        "PABR",
        "byte chunk root",
        "d3a15250aa4f96dfc70b386f007a51357667168f231ce3a5d5a330daafaaed06",
        "504142520a4b804219adbdf979fc97e09d347bd3d1f3eaaa367f8269fc4197601b3d9e61a2",
    ),
    (
        "PABN",
        "byte chunk node",
        "4b804219adbdf979fc97e09d347bd3d1f3eaaa367f8269fc4197601b3d9e61a2",
        "5041424e021527278c961a685176a9828bfaa831c108b6cff08ad7ecc1fcf55e70c387230c9d6998f9011e50f376325e48c49edcf18ce434de5ad4b5ca590bbde99c7dd668",
    ),
    (
        "PABL",
        "byte chunk leaf",
        "4b553ac3bd2bf5956b41e5048d7208ade0e89d4ca695bd1c96bba015bf8fb8b4",
        "5041424c0430313233",
    ),
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hash(s: &str) -> TreeHash {
    TreeHash::sha256(unhex(s).try_into().unwrap())
}

fn v2_store() -> MemStore {
    let store = MemStore::new();
    for (_, _, h, block) in V2_BLOCKS {
        store
            .put(hash(h), bytes::Bytes::from(unhex(block)))
            .unwrap();
    }
    store
}

fn is_v2_refusal(err: &RuleError) -> bool {
    matches!(err, RuleError::UnsupportedFormatVersion { version: 2 })
        && err.to_string().contains("format v2")
}

#[test]
fn every_v2_magic_is_refused_naming_format_v2() {
    for (magic, kind, _, block) in V2_BLOCKS {
        let bytes = unhex(block);
        assert_eq!(&bytes[..4], magic.as_bytes(), "{kind}");
        let err = BlockKind::from_magic(&bytes[..4]).unwrap_err();
        assert!(is_v2_refusal(&err), "{kind} ({magic}): {err}");
    }
}

#[test]
fn v2_node_blocks_are_refused_by_the_block_decoder_and_verifier() {
    for (magic, kind, h, block) in &V2_BLOCKS[..2] {
        let bytes = unhex(block);
        let err = protoarc_rule::decode_node_block(&bytes, None).unwrap_err();
        assert!(is_v2_refusal(&err), "{kind} ({magic}): {err}");
        let err = protoarc_rule::verify_stored_block(
            hash(h),
            &bytes,
            &protoarc_rule::Sha256Alg::new(),
            RedactionMode::None,
        )
        .unwrap_err();
        assert!(is_v2_refusal(&err), "{kind} ({magic}): {err}");
        let err = decode_node_block(&bytes).unwrap_err();
        assert!(
            matches!(&err, ArcError::Rule(e) if is_v2_refusal(e)),
            "{kind} ({magic}): {err}"
        );
    }
}

#[test]
fn a_v2_tree_in_a_store_is_refused_when_loaded() {
    let store = v2_store();
    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    for (magic, kind, h, _) in &V2_BLOCKS[..2] {
        let err = ProtoArc::from_cold_with_config(
            hash(h),
            &store,
            &DecodeOptions::untrusted(),
            cfg,
            RedactionMode::None,
        )
        .unwrap_err();
        assert!(
            matches!(&err, ArcError::Rule(e) if is_v2_refusal(e)),
            "{kind} ({magic}): {err}"
        );
        // Trusted decoding skips the digest check but still reads the magic.
        let err = ProtoArc::from_cold_with_config(
            hash(h),
            &store,
            &DecodeOptions::trusted(),
            cfg,
            RedactionMode::None,
        )
        .unwrap_err();
        assert!(
            matches!(&err, ArcError::Rule(e) if is_v2_refusal(e)),
            "{kind} ({magic}) trusted: {err}"
        );
    }
}

struct V2Reader(MemStore);

impl ChunkReader for V2Reader {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        // MemStore hands out `Arc<[u8]>`; leak one copy per read so the slice outlives the
        // call, which is fine in a test.
        let block = self.0.get(hash).ok()??;
        Some(Box::leak(block.to_vec().into_boxed_slice()))
    }
}

#[test]
fn a_v2_byte_chunk_tree_is_refused_when_borrowed_or_hydrated() {
    let reader = V2Reader(v2_store());
    let root = hash(V2_BLOCKS[2].2);
    let err =
        protoarc_tree::borrow_contiguous(&reader, root, false, &protoarc_rule::Sha256Alg::new())
            .unwrap_err();
    assert!(
        matches!(&err, ViewError::Arc(ArcError::Rule(e)) if is_v2_refusal(e)),
        "byte chunk root: {err}"
    );

    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let err = ColdView::open(
        &reader,
        hash(V2_BLOCKS[0].2),
        TreeDesc::sha256(RedactionMode::None, cfg),
    )
    .unwrap_err();
    assert!(
        matches!(&err, ViewError::Arc(ArcError::Rule(e)) if is_v2_refusal(e)),
        "ColdView over a v2 root: {err}"
    );
}
