//! Compatibility, canonical promotion, and multi-algorithm proof tests for `PARC3` v2 / `PATD` v3
//! (`MapScheme::Radix16V1`, `FieldKindTag::MapCollection = 0x12`, domain `protoarc:v3:map:radix16:v1`).

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{
    Blake3Hasher, FieldKindTag, MapScheme, PROFILE_VERSION, PROFILE_VERSION_V2, ProtoArcProfile,
    RedactionMode, RuleError, Sha256Hasher, decode_node_body_for_profile,
    verify_radix16_v1_absence_with, verify_radix16_v1_inclusion_with,
};
use protoarc_tree::{
    AlgorithmId, Blake3Alg, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue,
    MAP_COLLECTION_THRESHOLD, MapKey, MerkleMap, NodeKind, PathStep, ProtoArc, ProtoNode, Scalar,
    Sha256Alg, Subscript, TREE_DESC_VERSION, TREE_DESC_VERSION_V3, TreeDesc,
    encode_node_block_with, provisional_chunk_config,
};

fn map_path(field: u32, key: u64) -> FieldPath {
    FieldPath::new(vec![PathStep {
        field_number: field,
        subscript: Some(Subscript::Key(MapKey::Uint(key))),
    }])
}

#[test]
fn parc3_v2_and_patd_v3_descriptors_roundtrip_and_coexist_with_v1() {
    let cfg = provisional_chunk_config();
    let v1 = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
    let v2 = v1.with_map_scheme(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    });

    assert_eq!(v1.version(), PROFILE_VERSION);
    assert_eq!(v2.version(), PROFILE_VERSION_V2);
    assert_eq!(ProtoArcProfile::decode(&v1.encode()).unwrap(), v1);
    assert_eq!(ProtoArcProfile::decode(&v2.encode()).unwrap(), v2);

    // Algorithm-set digest is invariant across v1/v2; full_profile_digest distinguishes them.
    assert_eq!(
        v1.algorithm_set_digest::<Sha256Hasher>(),
        v2.algorithm_set_digest::<Sha256Hasher>()
    );
    assert_ne!(
        v1.full_profile_digest::<Sha256Hasher>(),
        v2.full_profile_digest::<Sha256Hasher>()
    );

    // PATD v2 <-> PARC3 v1 and PATD v3 <-> PARC3 v2 lockstep.
    let d1 = TreeDesc::from_profile(&v1, AlgorithmId::SHA256).unwrap();
    let d2 = TreeDesc::from_profile(&v2, AlgorithmId::BLAKE3).unwrap();
    assert_eq!(d1.version(), TREE_DESC_VERSION);
    assert_eq!(d2.version(), TREE_DESC_VERSION_V3);
    assert_eq!(TreeDesc::decode(&d1.encode()).unwrap(), d1);
    assert_eq!(TreeDesc::decode(&d2.encode()).unwrap(), d2);
    assert_eq!(d2.to_profile().unwrap().map_scheme(), v2.map_scheme());
}

#[test]
fn threshold_oscillation_insertion_order_and_reinsertion_are_canonical() {
    let scheme = MapScheme::Radix16V1 { threshold: 16 };

    // Build 16 entries (at threshold: stays inline 0x0F).
    let mut entries = BTreeMap::new();
    for i in 0..16u64 {
        entries.insert(MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i * 10)));
    }
    let mut fields = BTreeMap::new();
    fields.insert(1u32, FieldValue::map(entries));
    let arc16 = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        fields,
        vec![],
    )))
    .with_map_scheme(scheme)
    .unwrap();
    assert!(matches!(
        arc16.root().get_field(1),
        Some(FieldValue::Map(_))
    ));

    // 16 -> 17 promotes to FieldValue::MerkleMap (0x12).
    let d_add = FieldDiff::new(vec![FieldEdit {
        path: map_path(1, 16),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(160))),
    }]);
    let arc17 = arc16.fork(&d_add).unwrap();
    assert!(matches!(
        arc17.root().get_field(1),
        Some(FieldValue::MerkleMap(_))
    ));

    // 17 -> 16 demotes back to inline FieldValue::Map (0x0F) with identical root hash!
    let d_rm = FieldDiff::new(vec![FieldEdit {
        path: map_path(1, 16),
        op: EditOp::Remove,
    }]);
    let back16 = arc17.fork(&d_rm).unwrap();
    assert!(matches!(
        back16.root().get_field(1),
        Some(FieldValue::Map(_))
    ));
    assert_eq!(back16.tree_hash(), arc16.tree_hash());

    // Reverse insertion order + deletion/reinsertion produces byte-identical v2 root!
    let base_rev = ProtoArc::from_node(Arc::new(ProtoNode::empty(RedactionMode::None)))
        .with_map_scheme(scheme)
        .unwrap();
    let rev_edits: Vec<FieldEdit> = (0..17u64)
        .rev()
        .map(|i| FieldEdit {
            path: map_path(1, i),
            op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(i * 10))),
        })
        .collect();
    let rev_arc = base_rev.fork(&FieldDiff::new(rev_edits)).unwrap();
    assert!(matches!(
        rev_arc.root().get_field(1),
        Some(FieldValue::MerkleMap(_))
    ));
    assert_eq!(rev_arc.tree_hash(), arc17.tree_hash());
}

#[test]
fn canonical_reader_enforces_map_promotion_threshold_in_both_modes() {
    let sha = Sha256Alg::new();
    let scheme_v2 = MapScheme::Radix16V1 { threshold: 16 };

    for mode in [RedactionMode::None, RedactionMode::PlainHash] {
        // 17-entry inline map (valid under PARC3 v1, MUST be rejected under PARC3 v2).
        let mut entries = BTreeMap::new();
        for i in 0..17u64 {
            entries.insert(MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i)));
        }
        let mut fields = BTreeMap::new();
        fields.insert(1u32, FieldValue::map(entries));
        let inline_node = ProtoNode::new(mode, fields, vec![]);
        let inline_block = encode_node_block_with(&sha, &inline_node).unwrap();

        assert!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &inline_block[4..],
                None,
                MapScheme::Inline
            )
            .is_ok()
        );
        assert_eq!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &inline_block[4..],
                None,
                scheme_v2
            ),
            Err(RuleError::InvalidCollectionShape)
        );

        // 17-entry promoted MapCollection (valid under PARC3 v2, MUST be rejected under PARC3 v1).
        let promoted_node = inline_node.with_map_scheme(scheme_v2).unwrap();
        let promoted_block = encode_node_block_with(&sha, &promoted_node).unwrap();
        assert!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &promoted_block[4..],
                None,
                scheme_v2
            )
            .is_ok()
        );
        assert_eq!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &promoted_block[4..],
                None,
                MapScheme::Inline
            ),
            Err(RuleError::InvalidCollectionShape)
        );
    }
}

#[test]
fn radix16_v1_separates_sha256_routing_from_blake3_commitments_and_proofs() {
    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();

    let mm = MerkleMap::from_entries(
        (0..64u64).map(|i| (MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i * 7)))),
    )
    .unwrap();

    // Dedicated domain differs from legacy standalone MerkleMap::root_hash.
    let sha_promoted = mm.promoted_root_hash(&sha).unwrap();
    let blake_promoted = mm.promoted_root_hash(&blake).unwrap();
    assert_ne!(sha_promoted, mm.root_hash(&sha).unwrap());
    assert_ne!(blake_promoted, mm.root_hash(&blake).unwrap());
    assert_eq!(sha_promoted.algorithm_id(), AlgorithmId::SHA256);
    assert_eq!(blake_promoted.algorithm_id(), AlgorithmId::BLAKE3);

    // One physical trie topology verifies inclusion & absence proofs under BOTH SHA-256 and BLAKE3!
    let sha_inc = mm
        .prove_radix16_v1_inclusion(&MapKey::Uint(42), &sha)
        .unwrap();
    let blake_inc = mm
        .prove_radix16_v1_inclusion(&MapKey::Uint(42), &blake)
        .unwrap();
    assert_eq!(sha_inc.steps.len(), blake_inc.steps.len());

    let conv_inc = |p: &protoarc_tree::KeyedMapInclusionProof<protoarc_tree::TreeHash>| {
        protoarc_rule::KeyedMapInclusionProof {
            key: p.key.clone(),
            value: match &p.value {
                protoarc_rule::ProofValue::Scalar(s) => protoarc_rule::ProofValue::Scalar(*s),
                _ => unreachable!(),
            },
            sibling_entries: BTreeMap::new(),
            steps: p
                .steps
                .iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .iter()
                        .map(|(&slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len: p.len,
            inner_root: *p.inner_root.as_bytes(),
        }
    };
    assert!(verify_radix16_v1_inclusion_with::<Sha256Hasher>(
        *sha_promoted.as_bytes(),
        &conv_inc(&sha_inc),
        &cfg
    ));
    assert!(verify_radix16_v1_inclusion_with::<Blake3Hasher>(
        *blake_promoted.as_bytes(),
        &conv_inc(&blake_inc),
        &cfg
    ));

    // Absence proof under BLAKE3 on the exact same SHA-256-routed trie!
    let blake_abs = mm
        .prove_radix16_v1_absence(&MapKey::Uint(999), &blake)
        .unwrap();
    let conv_abs = match blake_abs {
        protoarc_rule::KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => protoarc_rule::KeyedMapAbsenceProof::EmptySlot {
            key,
            steps: steps
                .into_iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .into_iter()
                        .map(|(slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len,
            inner_root: *inner_root.as_bytes(),
        },
        protoarc_rule::KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => protoarc_rule::KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries: leaf_entries
                .into_iter()
                .map(|(k, v)| match v {
                    protoarc_rule::ProofValue::Scalar(s) => {
                        (k, protoarc_rule::ProofValue::Scalar(s))
                    }
                    _ => unreachable!(),
                })
                .collect(),
            steps: steps
                .into_iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .into_iter()
                        .map(|(slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len,
            inner_root: *inner_root.as_bytes(),
        },
        _ => protoarc_rule::KeyedMapAbsenceProof::Empty,
    };
    assert!(verify_radix16_v1_absence_with::<Blake3Hasher>(
        *blake_promoted.as_bytes(),
        &conv_abs,
        &cfg
    ));
    let _ = FieldKindTag::MapCollection;
}
