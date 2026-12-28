// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive tests for fail-closed structural block verification (`verify_protoarc_block`)
//! and streaming DAG closure verification (`verify_closure` / `verify_closure_with`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    Blake3Alg, BlockKind, HasherAlg, Keccak256Alg, LeafKind, MapKey, MapScheme, RedactionMode,
    Scalar, Sha256Alg, TreeHash, hidden_chunk_key,
};
use protoarc_tree::{
    BlockReader, ColdRef, ExpectedBlockKind, FieldValue, MemProvider, MemStore, MerkleCollection,
    MerkleMap, NodeRef, OrderedKey, OrderedProtoMap, ProtoArc, ProtoNode, ProviderError, RepArena,
    RepId, StorageProvider, Stub, StubKind, SyncMode, WriteTransaction, dehydrate_into_tx,
    verify_closure, verify_closure_allowing_missing, verify_closure_with, verify_protoarc_block,
};

fn build_rich_arc(mode: RedactionMode, map_scheme: MapScheme) -> ProtoArc {
    let child_msg = Arc::new(ProtoNode::new(
        mode,
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Int64(-42))),
            (2, FieldValue::string("nested-child")),
        ]),
        Vec::new(),
    ));

    // >16 scalar elements -> CollectionRoot(Values) + CollectionNode + CollectionChunk
    let repeated_scalars: Vec<FieldValue> = (0u64..40)
        .map(|i| FieldValue::Scalar(Scalar::Uint64(i)))
        .collect();

    // >16 message elements -> CollectionRoot(Message) + CollectionNode + Message leaves
    let repeated_msgs: Vec<FieldValue> = (0u64..25)
        .map(|i| {
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                mode,
                BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i)))]),
                Vec::new(),
            ))))
        })
        .collect();

    // >4 KiB bytes and >4 KiB multi-byte UTF-8 string -> ByteChunkRoot + ByteChunkNode + ByteChunkLeaf
    let big_bytes: Vec<u8> = (0..18_000).map(|i| (i % 251) as u8).collect();
    let big_string: String = "αβγδε".repeat(2_000); // 20,000 UTF-8 bytes crossing 4 KiB chunk boundaries!

    let mut fields = BTreeMap::from([
        (1, FieldValue::Message(NodeRef::Hot(child_msg))),
        (2, FieldValue::repeated(repeated_scalars)),
        (3, FieldValue::repeated(repeated_msgs)),
        (4, FieldValue::bytes(big_bytes)),
        (5, FieldValue::string(big_string)),
    ]);

    if mode == RedactionMode::None {
        let mut entries = BTreeMap::new();
        for i in 0u64..24 {
            let val = if i % 2 == 0 {
                FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                    RedactionMode::None,
                    BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i * 10)))]),
                    Vec::new(),
                ))))
            } else {
                FieldValue::bytes(vec![(i as u8).wrapping_add(1); 5_000])
            };
            entries.insert(MapKey::Uint(i), val);
        }
        fields.insert(
            6,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(entries).unwrap())),
        );
    }

    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(mode, fields, Vec::new())));
    if mode == RedactionMode::None {
        arc.with_map_scheme(map_scheme).unwrap()
    } else {
        arc
    }
}

#[test]
fn verify_closure_covers_every_v3_block_kind_across_sha256_blake3_and_keccak256() {
    let algs: [&dyn HasherAlg; 3] = [&Sha256Alg::new(), &Blake3Alg::new(), &Keccak256Alg::new()];
    let scheme = MapScheme::Radix16V1 { threshold: 0 };

    for alg in algs {
        let arc = build_rich_arc(RedactionMode::None, scheme);
        let provider = MemProvider::new();
        let mut tx = provider.begin_write().unwrap();
        let root = dehydrate_into_tx(&arc, alg, &provider.snapshot().unwrap(), &mut tx).unwrap();
        tx.commit(SyncMode::Buffered).unwrap();

        let snap = provider.snapshot().unwrap();
        let verified = verify_closure(
            [(root, ExpectedBlockKind::Message)],
            Some(RedactionMode::None),
            |h| snap.get(h),
        )
        .expect("full rich ProtoArc closure must verify cleanly");

        // Confirm every expected structural BlockKind appeared in the verified closure.
        let mut kinds = std::collections::HashSet::new();
        let mut saw_bytes_chunk = false;
        let mut saw_string_chunk = false;
        let mut saw_msg_list = false;
        let mut saw_val_list = false;
        for vb in verified.values() {
            kinds.insert(vb.kind);
            if vb.kind == BlockKind::ByteChunkRoot {
                if vb.is_string == Some(false) {
                    saw_bytes_chunk = true;
                } else if vb.is_string == Some(true) {
                    saw_string_chunk = true;
                }
            }
            if vb.kind == BlockKind::CollectionRoot {
                if vb.leaf_kind == Some(LeafKind::Message) {
                    saw_msg_list = true;
                } else if vb.leaf_kind == Some(LeafKind::Values) {
                    saw_val_list = true;
                }
            }
        }
        assert!(kinds.contains(&BlockKind::Message));
        assert!(kinds.contains(&BlockKind::Bucket));
        assert!(kinds.contains(&BlockKind::MapRoot));
        assert!(kinds.contains(&BlockKind::CollectionRoot));
        assert!(kinds.contains(&BlockKind::CollectionNode));
        assert!(kinds.contains(&BlockKind::CollectionChunk));
        assert!(kinds.contains(&BlockKind::ByteChunkRoot));
        assert!(kinds.contains(&BlockKind::ByteChunkNode));
        assert!(kinds.contains(&BlockKind::ByteChunkLeaf));
        assert!(saw_bytes_chunk && saw_string_chunk);
        assert!(saw_msg_list && saw_val_list);

        // Standalone single-block re-verification with ExpectedBlockKind::Any also succeeds.
        for (&h, expected_vb) in &verified {
            let raw = snap.get(&h).unwrap().unwrap();
            let standalone = verify_protoarc_block(h, &raw, ExpectedBlockKind::Any, None).unwrap();
            assert_eq!(standalone.kind, expected_vb.kind);
            assert_eq!(standalone.mode, expected_vb.mode);
            assert_eq!(standalone.is_string, expected_vb.is_string);
        }

        // Requesting the wrong redaction mode fails closed!
        let mode_err = verify_closure(
            [(root, ExpectedBlockKind::Message)],
            Some(RedactionMode::PlainHash),
            |h| snap.get(h),
        )
        .unwrap_err();
        assert!(
            mode_err
                .downcast_ref::<ProviderError>()
                .is_some_and(|e| { matches!(e, ProviderError::CorruptBlock { .. }) })
        );
    }
}

#[test]
fn verify_closure_handles_merkle_collection_and_ordered_proto_map_buckets() {
    let sha = Sha256Alg::new();
    let store = MemStore::new();

    // 1. MerkleCollection (Bucket interior nodes + Message leaf children in top-level fields)
    let leaves: Vec<ProtoNode> = (0u64..10)
        .map(|i| {
            ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i)))]),
                Vec::new(),
            )
        })
        .collect();
    let mc = MerkleCollection::from_leaves(leaves).unwrap();
    let mc_root_arc = mc.root().unwrap();
    let mc_root = mc_root_arc.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];

    let mc_verified = verify_closure(
        [(mc_root, ExpectedBlockKind::Bucket)],
        Some(RedactionMode::None),
        |h| store.get(h),
    )
    .expect("MerkleCollection bucket-to-message closure must verify");
    assert!(mc_verified.values().any(|v| v.kind == BlockKind::Bucket));
    assert!(mc_verified.values().any(|v| v.kind == BlockKind::Message));

    // 2. OrderedProtoMap (Bucket tree with both inline values and >4 KiB BytesTree values)
    let mut om = OrderedProtoMap::new();
    for i in 0u32..32 {
        let key = OrderedKey::from_bytes(format!("k/{i:04}").into_bytes());
        let val = if i == 7 {
            Bytes::from(vec![0xCD; 6_000])
        } else {
            Bytes::from(format!("v/{i}").into_bytes())
        };
        om = om.insert(key.as_bytes(), val);
    }
    let om_arc = om.to_proto_arc();
    let om_root = om_arc.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];
    let om_verified = verify_closure(
        [(om_root, ExpectedBlockKind::Bucket)],
        Some(RedactionMode::None),
        |h| store.get(h),
    )
    .expect("OrderedProtoMap bucket + ByteChunkRoot closure must verify");
    assert!(om_verified.values().any(|v| v.kind == BlockKind::Bucket));
    assert!(
        om_verified
            .values()
            .any(|v| v.kind == BlockKind::ByteChunkRoot && v.is_string == Some(false))
    );
}

#[test]
fn verify_closure_supports_plain_hash_and_hidden_chunk_markers() {
    let sha = Sha256Alg::new();
    let store = MemStore::new();

    // Build a PlainHash list of 40 scalars and replace the entire first chunk (0..16) with
    // chunk stubs so dehydration writes a `PH3H` PlainHashHiddenChunk marker under
    // `hidden_chunk_key(alg, &chunk_digest)`.
    let plain_arc = build_rich_arc(RedactionMode::PlainHash, MapScheme::Inline);
    let levels = plain_arc.root().list_levels(&sha, 2).unwrap().unwrap();
    let first_chunk_digest = levels.leaves()[0];

    let mut redacted_items: Vec<FieldValue> = Vec::with_capacity(40);
    for _ in 0..16 {
        redacted_items.push(FieldValue::Stub(Stub::new(
            StubKind::Chunk,
            ColdRef::single(first_chunk_digest),
        )));
    }
    for i in 16u64..40 {
        redacted_items.push(FieldValue::Scalar(Scalar::Uint64(i)));
    }
    let mut fields = plain_arc.root().fields().clone();
    fields.insert(2, FieldValue::repeated(redacted_items));
    let redacted_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        fields,
        Vec::new(),
    )));

    assert_eq!(
        redacted_arc.root_hash(&sha).unwrap(),
        plain_arc.root_hash(&sha).unwrap()
    );
    let root = redacted_arc.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];

    let verified = verify_closure(
        [(root, ExpectedBlockKind::Message)],
        Some(RedactionMode::PlainHash),
        |h| store.get(h),
    )
    .expect("PlainHash tree with PH3H hidden chunk marker must verify");

    let expected_marker_key = hidden_chunk_key(&sha, &first_chunk_digest);
    assert_eq!(
        verified.get(&expected_marker_key).map(|v| (v.kind, v.mode)),
        Some((
            BlockKind::PlainHashHiddenChunk,
            Some(RedactionMode::PlainHash)
        ))
    );
    assert!(
        verified
            .values()
            .any(|v| v.kind == BlockKind::PlainHashMessage)
    );
    assert!(
        verified
            .values()
            .any(|v| v.kind == BlockKind::PlainHashCollectionRoot)
    );
    assert!(
        verified
            .values()
            .any(|v| v.kind == BlockKind::PlainHashCollectionNode)
    );
    assert!(
        verified
            .values()
            .any(|v| v.kind == BlockKind::PlainHashCollectionChunk)
    );
    // Byte chunk trees remain mode-agnostic and verify cleanly under PlainHash allowed_mode.
    assert!(
        verified
            .values()
            .any(|v| v.kind == BlockKind::ByteChunkRoot && v.mode.is_none())
    );
}

#[test]
fn verify_protoarc_block_fails_closed_on_type_confusion_tampering_v2_and_opaque_blobs() {
    let sha = Sha256Alg::new();
    let scheme = MapScheme::Radix16V1 { threshold: 0 };
    let arc = build_rich_arc(RedactionMode::None, scheme);
    let store = MemStore::new();
    let root = arc.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];
    let closure =
        verify_closure([(root, ExpectedBlockKind::Message)], None, |h| store.get(h)).unwrap();

    // Locate representative blocks of each kind.
    let (&msg_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::Message)
        .unwrap();
    let (&bucket_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::Bucket)
        .unwrap();
    let (&map_root_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::MapRoot)
        .unwrap();
    let (&col_root_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::CollectionRoot && v.leaf_kind == Some(LeafKind::Values))
        .unwrap();
    let (&col_chunk_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::CollectionChunk)
        .unwrap();
    let (&bytes_root_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::ByteChunkRoot && v.is_string == Some(false))
        .unwrap();
    let (&string_root_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::ByteChunkRoot && v.is_string == Some(true))
        .unwrap();
    let (&bytes_leaf_h, _) = closure
        .iter()
        .find(|(_, v)| v.kind == BlockKind::ByteChunkLeaf && v.is_string == Some(false))
        .unwrap();

    let msg_b = store.get(&msg_h).unwrap().unwrap();
    let bucket_b = store.get(&bucket_h).unwrap().unwrap();
    let map_root_b = store.get(&map_root_h).unwrap().unwrap();
    let col_root_b = store.get(&col_root_h).unwrap().unwrap();
    let col_chunk_b = store.get(&col_chunk_h).unwrap().unwrap();
    let bytes_root_b = store.get(&bytes_root_h).unwrap().unwrap();
    let string_root_b = store.get(&string_root_h).unwrap().unwrap();
    let bytes_leaf_b = store.get(&bytes_leaf_h).unwrap().unwrap();

    // 1. Structural kind confusion must fail closed!
    assert!(verify_protoarc_block(msg_h, &msg_b, ExpectedBlockKind::Bucket, None).is_err());
    assert!(verify_protoarc_block(bucket_h, &bucket_b, ExpectedBlockKind::Message, None).is_err());
    assert!(
        verify_protoarc_block(
            map_root_h,
            &map_root_b,
            ExpectedBlockKind::CollectionRoot,
            None
        )
        .is_err()
    );
    assert!(
        verify_protoarc_block(col_root_h, &col_root_b, ExpectedBlockKind::MapRoot, None).is_err()
    );
    assert!(
        verify_protoarc_block(
            col_chunk_h,
            &col_chunk_b,
            ExpectedBlockKind::CollectionSubtree {
                leaf_kind: Some(LeafKind::Message),
            },
            None,
        )
        .is_err()
    );
    assert!(
        verify_protoarc_block(
            msg_h,
            &msg_b,
            ExpectedBlockKind::CollectionSubtree {
                leaf_kind: Some(LeafKind::Values),
            },
            None,
        )
        .is_err()
    );

    // 2. Bytes vs String chunk confusion must fail closed!
    assert!(
        verify_protoarc_block(
            bytes_root_h,
            &bytes_root_b,
            ExpectedBlockKind::ByteChunkRoot { is_string: true },
            None,
        )
        .is_err()
    );
    assert!(
        verify_protoarc_block(
            string_root_h,
            &string_root_b,
            ExpectedBlockKind::ByteChunkRoot { is_string: false },
            None,
        )
        .is_err()
    );
    assert!(
        verify_protoarc_block(
            bytes_leaf_h,
            &bytes_leaf_b,
            ExpectedBlockKind::ByteChunkSubtree { is_string: true },
            None,
        )
        .is_err()
    );

    // 3. Bit-flip tampering fails closed on every block kind!
    for (h, raw) in [
        (msg_h, &msg_b),
        (bucket_h, &bucket_b),
        (map_root_h, &map_root_b),
        (col_root_h, &col_root_b),
        (col_chunk_h, &col_chunk_b),
        (bytes_root_h, &bytes_root_b),
        (bytes_leaf_h, &bytes_leaf_b),
    ] {
        let mut tampered = raw.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            verify_protoarc_block(h, &tampered, ExpectedBlockKind::Any, None).is_err(),
            "tampered block {h} must fail verification"
        );
    }

    // 4. Format v2 magics (`PAB*`) and opaque non-ProtoArc blobs (including PARM) fail closed!
    for v2_magic in [b"PAB3", b"PABB", b"PABL", b"PABN", b"PABR"] {
        let mut v2_blob = v2_magic.to_vec();
        v2_blob.extend_from_slice(&[0u8; 8]);
        let h = sha.hash_parts(&[&v2_blob]);
        assert!(verify_protoarc_block(h, &v2_blob, ExpectedBlockKind::Any, None).is_err());
    }
    let opaque = b"arbitrary-non-protoarc-payload";
    let opaque_h = sha.hash_parts(&[opaque]);
    assert!(verify_protoarc_block(opaque_h, opaque, ExpectedBlockKind::Any, None).is_err());

    // MultiRep PARM block is valid under verify_block_digest (raw CAS), NOT under verify_protoarc_block.
    let arena = RepArena::new();
    let mrep = arena.intern_mrep(RepId::JsonRaw, Bytes::from_static(b"{\"k\":1}"));
    let mut parm = b"PARM".to_vec();
    parm.extend_from_slice(b"{\"k\":1}");
    assert!(verify_protoarc_block(mrep.block_hash, &parm, ExpectedBlockKind::Any, None).is_err());

    // 5. Malformed node body whose raw digest STILL matches `hash` (attacker-forged PA3M header
    //    with garbage body hashed directly with TAG_MESSAGE) must fail structural decoding!
    let garbage_body = b"\xff\xff\xff\xff\xff";
    let forged_hash = sha.hash_body(protoarc_rule::NodeKind::Message, garbage_body);
    let mut forged_block = b"PA3M".to_vec();
    forged_block.extend_from_slice(garbage_body);
    assert!(
        verify_protoarc_block(forged_hash, &forged_block, ExpectedBlockKind::Message, None)
            .is_err(),
        "valid digest over malformed PA3M body must fail closed!"
    );

    // 6. Empty ByteChunkNode (count == 0) with valid hash must fail closed!
    let empty_node_hash = sha.hash_chunk_node(false, &[]);
    let empty_node_block = b"PA3I\x00";
    assert!(
        verify_protoarc_block(
            empty_node_hash,
            empty_node_block,
            ExpectedBlockKind::ByteChunkSubtree { is_string: false },
            None,
        )
        .is_err(),
        "empty PA3I chunk node must fail closed"
    );
}

#[test]
fn verify_closure_reports_missing_blocks_and_rejects_mixed_mode_or_conflicting_dag_edges() {
    let sha = Sha256Alg::new();
    let arc = build_rich_arc(RedactionMode::None, MapScheme::Radix16V1 { threshold: 0 });
    let store = MemStore::new();
    let root = arc.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];

    // Copy closure into a map and delete one interior child -> must fail with MissingBlock!
    let full =
        verify_closure([(root, ExpectedBlockKind::Message)], None, |h| store.get(h)).unwrap();
    let victim = *full.keys().find(|&&h| h != root).unwrap();
    let mut partial: HashMap<TreeHash, Bytes> = full
        .keys()
        .filter(|&&h| h != victim)
        .map(|&h| (h, store.get(&h).unwrap().unwrap()))
        .collect();

    let missing_err = verify_closure(
        [(root, ExpectedBlockKind::Message)],
        Some(RedactionMode::None),
        |h| Ok(partial.get(h).cloned()),
    )
    .unwrap_err();
    match missing_err.downcast_ref::<ProviderError>() {
        Some(ProviderError::MissingBlock(h)) => assert_eq!(*h, victim),
        other => panic!("expected MissingBlock({victim}), got {other:?}"),
    }

    // `verify_closure_allowing_missing` reports the absent cold branch with its expected kind
    // while still verifying every present block in the partial store.
    let mut present_verified = 0usize;
    let mut missing_seen = Vec::new();
    verify_closure_allowing_missing(
        [(root, ExpectedBlockKind::Message)],
        Some(RedactionMode::None),
        |h| Ok(partial.get(h).cloned()),
        |_, _, _| {
            present_verified += 1;
            Ok(())
        },
        |h, expected| {
            missing_seen.push((h, expected));
            Ok(())
        },
    )
    .expect("partial closure should prune missing branch via on_missing");
    assert!(present_verified > 0);
    assert!(missing_seen.iter().any(|&(h, _)| h == victim));

    // Restore victim, then test DAG multi-edge conflict: pass the same root once as Message and
    // once as Bucket in `roots` -> second edge must fail closed!
    partial.insert(victim, store.get(&victim).unwrap().unwrap());
    let mut visited_count = 0usize;
    let conflict_err = verify_closure_with(
        [
            (root, ExpectedBlockKind::Message),
            (root, ExpectedBlockKind::Bucket),
        ],
        None,
        |h| Ok(partial.get(h).cloned()),
        |_, _, _| {
            visited_count += 1;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(
        conflict_err
            .downcast_ref::<ProviderError>()
            .is_some_and(|e| matches!(e, ProviderError::CorruptBlock { .. }))
    );

    // Mixed-mode parent -> child rejection even when `allowed_mode == None`:
    // craft a PA3M parent pointing to a cold PH3M child digest.
    let ph_child = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(7)))]),
        Vec::new(),
    )));
    let ph_store = MemStore::new();
    let ph_child_hash = ph_child.dehydrate_with(&[&sha], &ph_store).unwrap()[&sha.algorithm_id()];
    let mixed_parent = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::Message(NodeRef::Cold(ColdRef::single(ph_child_hash))),
        )]),
        Vec::new(),
    )));
    let mixed_root = mixed_parent.dehydrate_with(&[&sha], &ph_store).unwrap()[&sha.algorithm_id()];

    let mixed_err = verify_closure([(mixed_root, ExpectedBlockKind::Message)], None, |h| {
        ph_store.get(h)
    })
    .unwrap_err();
    assert!(
        mixed_err
            .downcast_ref::<ProviderError>()
            .is_some_and(|e| matches!(e, ProviderError::CorruptBlock { .. })),
        "PA3M parent pointing to PH3M child must fail closed even when allowed_mode is None"
    );
}
