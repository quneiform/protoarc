// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 runtime `ByteRange` slices, `O(log N)` cold chunk-tree `PatchTree` mutations,
//! cold byte-range proofs, and `#![no_std]` `FieldByteRangeUpdateWitness` verification tests.

use std::collections::BTreeMap;

use protoarc_tree::{
    ArcError, Blake3Alg, ByteRange, Bytes, CountingBlockStore, DecodeOptions, FieldPath,
    FieldValue, Keccak256Alg, MapKey, MapScheme, MemStore, NodeRef, PatchError, PatchTree,
    PathStep, ProtoArc, ProtoNode, RedactionMode, Sha256Alg, verify_and_update_field_byte_range,
    verify_field_byte_range_proof,
};

fn build_64k_tree_with_radix_map() -> (ProtoArc, Vec<u8>, String) {
    // 64 KiB binary blob (16 x 4 KiB chunks) + 40 KiB UTF-8 string with a 3-byte UTF-8 char
    // ('€', 0xE2 0x82 0xAC) straddling the 4096-byte chunk boundary (offsets 4095..4098).
    let payload: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 8)) & 0xFF) as u8)
        .collect();

    let mut utf8_bytes = vec![b'a'; 4095];
    utf8_bytes.extend_from_slice("€".as_bytes()); // 4095, 4096, 4097
    utf8_bytes.resize(40_960, b'z');
    let text = String::from_utf8(utf8_bytes).expect("valid UTF-8");

    let mut map_entries = BTreeMap::new();
    for i in 0..24u32 {
        let mut child_fields = BTreeMap::new();
        if i == 7 {
            child_fields.insert(1, FieldValue::bytes(payload.clone()));
            child_fields.insert(2, FieldValue::string(text.clone()));
        } else {
            child_fields.insert(1, FieldValue::bytes(vec![i as u8; 128]));
        }
        let child = ProtoNode::new(RedactionMode::None, child_fields, Vec::new());
        map_entries.insert(
            MapKey::String(format!("slot-{i:02}")),
            FieldValue::Message(NodeRef::hot(child)),
        );
    }

    let mut root_fields = BTreeMap::new();
    root_fields.insert(10, FieldValue::map(map_entries));
    let arc = ProtoArc::new(RedactionMode::None, root_fields, Vec::new())
        .with_map_scheme(MapScheme::Radix16V1 { threshold: 8 })
        .expect("promote map to Radix16V1");
    (arc, payload, text)
}

fn slot7_bytes_path(range: Option<ByteRange>) -> FieldPath {
    let mut leaf = PathStep::field(1);
    leaf.byte_range = range;
    FieldPath::new(vec![
        PathStep::key(10, MapKey::String("slot-07".into())),
        leaf,
    ])
}

fn slot7_string_path(range: Option<ByteRange>) -> FieldPath {
    let mut leaf = PathStep::field(2);
    leaf.byte_range = range;
    FieldPath::new(vec![
        PathStep::key(10, MapKey::String("slot-07".into())),
        leaf,
    ])
}

#[test]
fn cold_byte_slice_reads_only_overlapping_chunks_and_preserves_d9_fail_closed() {
    let (hot, payload, _) = build_64k_tree_with_radix_map();
    let store = CountingBlockStore::new(MemStore::new());
    let root_hash = hot.dehydrate(&store).expect("dehydrate");

    let opts = DecodeOptions::untrusted().with_map_scheme(hot.map_scheme());
    let cold = ProtoArc::from_cold_with(root_hash, &store, &opts, RedactionMode::None)
        .expect("from_cold_with");

    let slice_path = slot7_bytes_path(Some(ByteRange::bounded(8_200, 8_240)));
    // Whole-value APIs continue to fail closed per Disclosure Law D9.
    assert!(matches!(
        hot.get(&slice_path),
        Err(ArcError::ByteRangeNotSupported { field_number: 1 })
    ));
    // Non-terminal byte_range fails closed on get_bytes_slice too.
    let mut bad_parent = PathStep::key(10, MapKey::String("slot-07".into()));
    bad_parent.byte_range = Some(ByteRange::bounded(0, 4));
    let bad_path = FieldPath::new(vec![bad_parent, PathStep::field(1)]);
    assert!(matches!(
        hot.get_bytes_slice(&bad_path),
        Err(ArcError::ByteRangeNotSupported { field_number: 10 })
    ));

    // Hot slice matches exact payload range.
    let hot_slice = hot
        .get_bytes_slice(&slice_path)
        .expect("hot slice")
        .expect("present");
    assert_eq!(&hot_slice[..], &payload[8_200..8_240]);

    // Cold non-hydrating slice fails closed with ColdNode / ColdBytes.
    assert!(cold.get_bytes_slice(&slice_path).is_err());

    // Cold hydrating slice reads ONLY the routing spine + 1 overlapping 4 KiB leaf chunk
    // (nowhere near the 16 leaf chunks = 65,536 bytes of the blob).
    store.reset_counters();
    let cold_slice = cold
        .get_bytes_slice_hydrating(&slice_path, &store)
        .expect("cold hydrating slice")
        .expect("present");
    assert_eq!(&cold_slice[..], &payload[8_200..8_240]);
    let c = store.counters();
    assert!(
        c.bytes_read < 10_000,
        "expected sub-linear chunk read (< 10 KiB for 64 KiB blob), read {} bytes across {} gets",
        c.bytes_read,
        c.gets
    );
}

#[test]
fn fork_patch_hydrating_overwrites_cold_chunk_tree_in_sublinear_io_with_exact_inverse() {
    let (hot, _, _) = build_64k_tree_with_radix_map();
    let store = CountingBlockStore::new(MemStore::new());
    let root_hash = hot.dehydrate(&store).expect("dehydrate");

    let opts = DecodeOptions::untrusted().with_map_scheme(hot.map_scheme());
    let cold = ProtoArc::from_cold_with(root_hash, &store, &opts, RedactionMode::None)
        .expect("from_cold_with");

    let target_path = slot7_bytes_path(None);
    let mut patch = PatchTree::new();
    patch
        .insert_byte_overwrite(
            target_path.clone(),
            12_300,
            Bytes::from_static(b"PROTOARC-0.8-SUBCHUNK-PATCH"),
        )
        .expect("insert overwrite");

    let hot_forked = hot.fork_patch(&patch).expect("hot fork_patch");

    store.reset_counters();
    let (cold_forked, inverse) = cold
        .fork_patch_with_inverse_hydrating(&patch, &store)
        .expect("cold fork_patch_with_inverse_hydrating");
    let c = store.counters();

    assert_eq!(cold_forked.tree_hash(), hot_forked.tree_hash());
    assert!(
        c.bytes_read < 10_000 && c.bytes_written < 10_000,
        "expected O(log N) cold chunk overwrite (< 10 KiB I/O on 64 KiB blob), got read={} written={}",
        c.bytes_read,
        c.bytes_written
    );

    // Reading back the patched slice from the still-cold forked tree yields the new bytes.
    let read_back = cold_forked
        .get_bytes_slice_hydrating(
            &slot7_bytes_path(Some(ByteRange::bounded(12_300, 12_327))),
            &store,
        )
        .expect("read patched slice")
        .expect("present");
    assert_eq!(&read_back[..], b"PROTOARC-0.8-SUBCHUNK-PATCH");

    // Applying the inverse patch on the cold forked tree restores the exact original root hash!
    let restored = cold_forked
        .fork_patch_hydrating(&inverse, &store)
        .expect("apply inverse cold");
    assert_eq!(restored.tree_hash(), root_hash);

    // Length-changing splice on cold chunk tree also matches hot fork_patch bit-for-bit.
    let mut splice_patch = PatchTree::new();
    splice_patch
        .insert_byte_splice(
            target_path,
            500,
            490 + 20,
            Bytes::from_static(b"INSERTED-LONGER-SPAN-08"),
        )
        .expect("insert splice");
    let hot_spliced = hot_forked.fork_patch(&splice_patch).expect("hot splice");
    let cold_spliced = cold_forked
        .fork_patch_hydrating(&splice_patch, &store)
        .expect("cold splice");
    assert_eq!(cold_spliced.tree_hash(), hot_spliced.tree_hash());
}

#[test]
fn cold_string_utf8_overwrites_handle_chunk_boundaries_and_reject_invalid_utf8() {
    let (hot, _, _) = build_64k_tree_with_radix_map();
    let store = MemStore::new();
    let root_hash = hot.dehydrate(&store).expect("dehydrate");
    let opts = DecodeOptions::untrusted().with_map_scheme(hot.map_scheme());
    let cold =
        ProtoArc::from_cold_with(root_hash, &store, &opts, RedactionMode::None).expect("from_cold");

    let str_path = slot7_string_path(None);

    // 1. Interior valid UTF-8 overwrite updates cold chunk tree without full hydration.
    let mut ok_patch = PatchTree::new();
    ok_patch
        .insert_byte_overwrite(str_path.clone(), 20_000, Bytes::from_static(b"hello-08"))
        .unwrap();
    let cold_ok = cold.fork_patch_hydrating(&ok_patch, &store).unwrap();
    let hot_ok = hot.fork_patch(&ok_patch).unwrap();
    assert_eq!(cold_ok.tree_hash(), hot_ok.tree_hash());

    // 2. Invalid UTF-8 byte overwrite inside a string chunk fails closed with NonUtf8StringPatch.
    let mut bad_utf8 = PatchTree::new();
    bad_utf8
        .insert_byte_overwrite(str_path.clone(), 20_000, Bytes::from_static(&[0xFF, 0xFE]))
        .unwrap();
    assert_eq!(
        cold.fork_patch_hydrating(&bad_utf8, &store),
        Err(PatchError::NonUtf8StringPatch)
    );

    // 3. Overwriting ONLY byte 4095 (the leading 0xE2 of '€' straddling 4095..4098) with 'X'
    //    orphans 0x82 0xAC at 4096..4098 and MUST fail closed with NonUtf8StringPatch!
    let mut orphan_boundary = PatchTree::new();
    orphan_boundary
        .insert_byte_overwrite(str_path.clone(), 4095, Bytes::from_static(b"X"))
        .unwrap();
    assert_eq!(
        cold.fork_patch_hydrating(&orphan_boundary, &store),
        Err(PatchError::NonUtf8StringPatch)
    );

    // 4. Replacing the full 3-byte straddling '€' at 4095..4098 with "USD" is valid UTF-8 and succeeds!
    let mut valid_straddle = PatchTree::new();
    valid_straddle
        .insert_byte_overwrite(str_path, 4095, Bytes::from_static(b"USD"))
        .unwrap();
    let cold_straddle = cold.fork_patch_hydrating(&valid_straddle, &store).unwrap();
    let hot_straddle = hot.fork_patch(&valid_straddle).unwrap();
    assert_eq!(cold_straddle.tree_hash(), hot_straddle.tree_hash());
}

#[test]
fn nostd_field_byte_range_update_witness_verifies_across_algs_modes_and_cold_trees() {
    let (hot, _, _) = build_64k_tree_with_radix_map();
    let store = CountingBlockStore::new(MemStore::new());
    let sha_alg = Sha256Alg::new();
    let b3_alg = Blake3Alg::new();
    let k256_alg = Keccak256Alg::new();
    let roots = hot
        .dehydrate_with(&[&sha_alg, &b3_alg, &k256_alg], &store)
        .expect("dehydrate multi-alg");

    let target_path = slot7_bytes_path(None);
    let new_slice = Bytes::from_static(b"WITNESS-VERIFIED-OVERWRITE-08");
    let mut patch = PatchTree::new();
    patch
        .insert_byte_overwrite(target_path.clone(), 4_090, new_slice.clone())
        .unwrap(); // Straddles chunk 0 and chunk 1 (4090..4119)!
    let expected_after = hot.fork_patch(&patch).unwrap();

    for alg in [
        &sha_alg as &dyn protoarc_tree::HasherAlg,
        &b3_alg,
        &k256_alg,
    ] {
        let old_root = roots[&alg.algorithm_id()];
        let opts = DecodeOptions::untrusted().with_map_scheme(hot.map_scheme());
        let cold = ProtoArc::from_cold_with_alg(old_root, alg, &store, &opts, RedactionMode::None)
            .expect("from_cold_with_alg");

        store.reset_counters();
        let cold_proof = cold
            .prove_byte_range_hydrating_with(
                &target_path,
                ByteRange::bounded(4_090, 4_119),
                alg,
                &store,
                &opts,
            )
            .expect("cold prove_byte_range");
        assert!(verify_field_byte_range_proof(
            old_root,
            &cold_proof,
            RedactionMode::None
        ));
        assert!(
            store.counters().bytes_read < 14_000,
            "cold proof read too many bytes: {}",
            store.counters().bytes_read
        );

        let witness = cold
            .witness_byte_range_overwrite_hydrating_with(
                &target_path,
                4_090,
                new_slice.clone(),
                alg,
                &store,
                &opts,
            )
            .expect("cold witness_byte_range_overwrite");
        let computed_new_root =
            verify_and_update_field_byte_range(old_root, &witness, RedactionMode::None)
                .expect("verify_and_update_field_byte_range");
        assert_eq!(computed_new_root, expected_after.root_hash(alg).unwrap());

        // Negative control 1: shifting overwrite_start outside opened chunk window fails closed.
        let mut out_of_window = witness.clone();
        out_of_window.overwrite_start = 20_000;
        assert!(
            verify_and_update_field_byte_range(old_root, &out_of_window, RedactionMode::None)
                .is_err()
        );

        // Negative control 2: wrong old_root fails closed.
        assert!(
            verify_and_update_field_byte_range(computed_new_root, &witness, RedactionMode::None)
                .is_err()
        );
    }

    // Negative control 3: orphaning straddling UTF-8 byte 4095 via forged witness fails closed!
    let str_path = slot7_string_path(None);
    let str_proof = hot
        .prove_byte_range(&str_path, ByteRange::bounded(4_090, 4_096))
        .expect("prove chunk 0 of string");
    let forged_str_witness = protoarc_tree::FieldByteRangeUpdateWitness {
        proof: str_proof,
        overwrite_start: 4_095,
        new_bytes: b"X".to_vec(),
    };
    assert!(
        verify_and_update_field_byte_range(
            hot.tree_hash(),
            &forged_str_witness,
            RedactionMode::None
        )
        .is_err(),
        "verifier must reject overwriting leading byte of chunk-straddling UTF-8 scalar"
    );

    // Also verify PlainHash redaction mode (zero sibling plaintext disclosed in witness!).
    let mut ph_fields = BTreeMap::new();
    ph_fields.insert(1, FieldValue::string("top-secret-sibling"));
    ph_fields.insert(2, FieldValue::bytes(vec![0x42; 16_384]));
    let ph_arc = ProtoArc::new(RedactionMode::PlainHash, ph_fields, Vec::new());
    let f2 = FieldPath::fields(&[2]);
    let ph_witness = ph_arc
        .witness_byte_range_overwrite(&f2, 9_000, Bytes::from_static(b"PLAIN-HASH-OK"))
        .expect("PlainHash byte-range witness");
    let mut ph_patch = PatchTree::new();
    ph_patch
        .insert_byte_overwrite(f2, 9_000, Bytes::from_static(b"PLAIN-HASH-OK"))
        .unwrap();
    let ph_after = ph_arc.fork_patch(&ph_patch).unwrap();
    let ph_new_root = verify_and_update_field_byte_range(
        ph_arc.tree_hash(),
        &ph_witness,
        RedactionMode::PlainHash,
    )
    .expect("verify PlainHash byte-range witness");
    assert_eq!(ph_new_root, ph_after.tree_hash());
}

#[test]
fn five_chunk_trailing_singleton_internal_node_hydrates_proves_and_patches_cleanly() {
    // 20,000 bytes = 5 x 4 KiB chunks under arity 4: level 1 has `[node(0..4), node(4..5)]`,
    // where `node(4..5)` is a canonical 1-child non-root `ByteChunkNode`.
    let blob: Vec<u8> = (0..20_000usize).map(|i| (i % 251) as u8).collect();
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::bytes(blob.clone()));
    let hot = ProtoArc::new(RedactionMode::None, fields, Vec::new());

    let store = MemStore::new();
    let root = hot.dehydrate(&store).expect("dehydrate 5-chunk tree");
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).expect("from_cold");

    // 1. Whole-leaf cold hydration (`load_chunk_tree`).
    let full = cold
        .hydrate_path(&FieldPath::fields(&[1]), &store)
        .expect("hydrate 5-chunk leaf");
    assert_eq!(full.tree_hash(), root);

    // 2. Cold slice read & cold range proof inside the 5th chunk (`17_000..17_032`).
    let mut step = PathStep::field(1);
    step.byte_range = Some(ByteRange::bounded(17_000, 17_032));
    let slice_path = FieldPath::new(vec![step]);
    let got = cold
        .get_bytes_slice_hydrating(&slice_path, &store)
        .expect("5th chunk slice")
        .unwrap();
    assert_eq!(got.as_ref(), &blob[17_000..17_032]);

    let val_path = FieldPath::fields(&[1]);
    let rp = cold
        .prove_byte_range_hydrating(&val_path, ByteRange::bounded(17_000, 17_032), &store)
        .expect("5th chunk cold proof");
    assert!(verify_field_byte_range_proof(
        root,
        &rp,
        RedactionMode::None
    ));

    // 3. Cold patch + `#![no_std]` update witness on the 5th chunk.
    let witness = cold
        .witness_byte_range_overwrite_hydrating(
            &val_path,
            17_000,
            Bytes::from_static(&[0xCC; 16]),
            &store,
        )
        .expect("5th chunk overwrite witness");
    let mut patch = PatchTree::new();
    patch
        .insert_byte_overwrite(val_path, 17_000, Bytes::from_static(&[0xCC; 16]))
        .unwrap();
    let patched_cold = cold
        .fork_patch_hydrating(&patch, &store)
        .expect("5th chunk cold patch");
    let patched_hot = hot.fork_patch(&patch).expect("5th chunk hot patch");
    let verified_root =
        verify_and_update_field_byte_range(root, &witness, RedactionMode::None).unwrap();
    assert_eq!(patched_cold.tree_hash(), patched_hot.tree_hash());
    assert_eq!(verified_root, patched_hot.tree_hash());
}
