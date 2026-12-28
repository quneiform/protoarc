// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-verification tests proving that `protoarc_rule::proof_codec`'s `#![no_std]` canonical
//! encoder/decoder produces byte-for-byte identical Protobuf wire bytes to `buffa`'s generated
//! `protoarc.proof` messages (`proto/protoarc/proof.proto`) across every proof type and rejects
//! non-canonical or tampered wire encodings.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{
    AlgorithmId, Blake3Alg, ByteRange, CONCEPT_ENTRY_COUNT_FIELD, CONCEPT_ENTRY_INTERVALS_FIELD,
    ChunkTreeConfig, CutCommitment, CutWindowedWashoutProof, DERIVED_INDEX_DIR_FIELD,
    DERIVED_INDEX_ENTRIES_FIELD, FieldPath, Keccak256Alg, MapKey, ProofEnvelope, RedactionMode,
    RuleError, Scalar, Sha256Alg, TreeHash, UnknownField, WireType, compute_cut_commitment,
    decode_byte_range_proof, decode_collection_proof, decode_cut_commitment,
    decode_cut_windowed_washout_proof, decode_field_byte_range_proof, decode_field_proof,
    decode_keyed_map_absence_proof, decode_keyed_map_inclusion_proof,
    decode_map_field_absence_proof, decode_proof_envelope, verify_byte_range_proof,
    verify_collection_proof, verify_cut_windowed_washout, verify_field_byte_range_proof,
    verify_keyed_map_absence, verify_keyed_map_inclusion, verify_map_field_absence, verify_proof,
};
use protoarc_tree::{
    Bytes, FieldValue, MapScheme, MerkleCollection, MerkleMap, NodeRef, PathStep, ProtoArc,
    ProtoNode, provisional_chunk_config,
};
use protoarc_wire::proto;

fn assert_buffa_wire_parity<M: buffa::Message>(rule_bytes: &[u8]) {
    let decoded = M::decode_from_slice(rule_bytes)
        .expect("buffa must decode canonical protoarc_rule proof wire bytes");
    let reencoded = decoded.encode_to_vec();
    assert_eq!(
        rule_bytes,
        reencoded.as_slice(),
        "protoarc_rule::proof_codec bytes must match buffa canonical re-encoding byte-for-byte"
    );
}

#[test]
fn bundled_proof_proto_matches_workspace_root() {
    let crate_copy = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proto/protoarc/proof.proto"
    ))
    .unwrap();
    let root_copy = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proto/protoarc/proof.proto"
    ))
    .unwrap();
    assert_eq!(crate_copy, root_copy);
}

#[test]
fn field_proof_all_scalars_collections_maps_unknowns_and_plain_hash_match_buffa() {
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();

    // Cover every scalar variant (including negative values, -0.0, NaN bit patterns), inline and
    // chunked bytes/strings, list collections (>16 elems), inline maps, Radix16V1 maps, and
    // unknown fields across NONE and PLAIN_HASH modes and SHA-256 / BLAKE3 / Keccak-256.
    let nan_f32 = f32::from_bits(0x7fc0_1234);
    let neg_zero_f64 = f64::from_bits(0x8000_0000_0000_0000);

    let list_values: Vec<FieldValue> = (0..20i32)
        .map(|i| FieldValue::Scalar(Scalar::Int32(i - 10)))
        .collect();
    let mut radix_map = MerkleMap::empty();
    for i in 0..24u64 {
        radix_map = radix_map
            .insert(
                MapKey::Int(i as i64 - 12),
                FieldValue::Scalar(Scalar::Uint64(i * 100)),
            )
            .unwrap();
    }
    let inline_map = BTreeMap::from([
        (MapKey::Bool(false), FieldValue::Scalar(Scalar::Bool(true))),
        (MapKey::Bool(true), FieldValue::Scalar(Scalar::Bool(false))),
    ]);

    for mode in [RedactionMode::None, RedactionMode::PlainHash] {
        let mut fields = BTreeMap::new();
        fields.insert(1, FieldValue::Scalar(Scalar::Bool(false)));
        fields.insert(2, FieldValue::Scalar(Scalar::Int32(-123_456)));
        fields.insert(3, FieldValue::Scalar(Scalar::Int64(-9_876_543_210)));
        fields.insert(4, FieldValue::Scalar(Scalar::Uint32(42)));
        fields.insert(5, FieldValue::Scalar(Scalar::Uint64(u64::MAX)));
        fields.insert(6, FieldValue::Scalar(Scalar::Float(nan_f32)));
        fields.insert(7, FieldValue::Scalar(Scalar::Double(neg_zero_f64)));
        fields.insert(8, FieldValue::Scalar(Scalar::Enum(-7)));
        fields.insert(9, FieldValue::Bytes(Bytes::from_static(b"short")));
        fields.insert(10, FieldValue::string("hello"));
        fields.insert(11, FieldValue::Bytes(Bytes::from(vec![0xAB; 256])));
        fields.insert(12, FieldValue::Repeated(Arc::from(list_values.clone())));
        fields.insert(13, FieldValue::map(inline_map.clone()));
        if mode == RedactionMode::None {
            fields.insert(14, FieldValue::MerkleMap(Arc::new(radix_map.clone())));
        }

        let unknown = vec![
            UnknownField::new(99, WireType::Varint, vec![0x01]),
            UnknownField::new(100, WireType::Fixed32, vec![1, 2, 3, 4]),
            UnknownField::new(101, WireType::Fixed64, vec![1, 2, 3, 4, 5, 6, 7, 8]),
            UnknownField::new(102, WireType::LengthDelimited, b"opaque".to_vec()),
        ];

        let scheme = if mode == RedactionMode::None {
            MapScheme::Radix16V1 { threshold: 16 }
        } else {
            MapScheme::Inline
        };
        let node = ProtoNode::with_config_and_scheme(
            protoarc_rule::NodeKind::Message,
            mode,
            scheme,
            fields,
            unknown,
            cfg,
        )
        .unwrap();
        let arc = ProtoArc::from_node(Arc::new(node));

        let mut test_paths = vec![
            FieldPath::fields(&[1]),
            FieldPath::fields(&[2]),
            FieldPath::fields(&[3]),
            FieldPath::fields(&[6]),
            FieldPath::fields(&[7]),
            FieldPath::fields(&[8]),
            FieldPath::fields(&[9]),
            FieldPath::fields(&[10]),
            FieldPath::fields(&[11]),
            FieldPath::new(vec![PathStep::index(12, 17)]),
            FieldPath::new(vec![PathStep::key(13, MapKey::Bool(true))]),
        ];
        if mode == RedactionMode::None {
            test_paths.push(FieldPath::new(vec![PathStep::key(14, MapKey::Int(-5))]));
        }

        let algs: [&dyn protoarc_rule::HasherAlg; 3] =
            [&Sha256Alg::new(), &Blake3Alg::new(), &Keccak256Alg::new()];
        for alg in algs {
            let root = arc.root_hash(alg).unwrap();
            for path in &test_paths {
                let proof = arc.prove_with(path, alg).unwrap();
                let wire = proof.to_wire_bytes();
                assert_buffa_wire_parity::<proto::FieldProof>(&wire);

                let decoded = decode_field_proof(&wire).unwrap();
                // NaN != NaN under PartialEq, so verify re-encoding identity and verification.
                assert_eq!(decoded.to_wire_bytes(), wire);
                assert!(verify_proof(root, &decoded, &cfg, mode));

                let env = ProofEnvelope::Field(proof);
                let env_wire = env.to_wire_bytes();
                assert_buffa_wire_parity::<proto::ProofEnvelope>(&env_wire);
                let decoded_env = decode_proof_envelope(&env_wire).unwrap();
                assert_eq!(decoded_env.to_wire_bytes(), env_wire);
            }
        }
    }
}

#[test]
fn byte_range_collection_map_absence_and_cut_washout_proofs_match_buffa() {
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
    let default_cfg = provisional_chunk_config();

    // 1. ByteRangeProof & FieldByteRangeProof (inline and chunked).
    let arc = ProtoArc::from_node(Arc::new(
        ProtoNode::with_chunk_config(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::string("inline-utf8-value")),
                (2, FieldValue::Bytes(Bytes::from(vec![0xCD; 512]))),
            ]),
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ));
    let root = arc.tree_hash();
    for (field, range) in [
        (1u32, ByteRange::bounded(0, 6)),
        (2u32, ByteRange::bounded(70, 150)),
    ] {
        let fbr = arc
            .prove_byte_range_with(&FieldPath::fields(&[field]), range, &Sha256Alg::new())
            .unwrap();
        let fbr_wire = fbr.to_wire_bytes();
        assert_buffa_wire_parity::<proto::FieldByteRangeProof>(&fbr_wire);
        let decoded_fbr = decode_field_byte_range_proof(&fbr_wire).unwrap();
        assert_eq!(decoded_fbr, fbr);
        assert!(verify_field_byte_range_proof(
            root,
            &decoded_fbr,
            &cfg,
            RedactionMode::None
        ));

        let br_wire = fbr.range_proof.to_wire_bytes();
        assert_buffa_wire_parity::<proto::ByteRangeProof>(&br_wire);
        let decoded_br = decode_byte_range_proof(&br_wire).unwrap();
        assert_eq!(decoded_br, fbr.range_proof);
        if let protoarc_rule::ProofValue::Stub { digest, .. } = fbr.field_proof.value {
            assert!(verify_byte_range_proof(digest, &decoded_br, &cfg));
        }
    }

    // 2. CollectionProof.
    let leaves: Vec<ProtoNode> = (0..12u64)
        .map(|i| {
            ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i)))]),
                Vec::new(),
            )
        })
        .collect();
    let col = MerkleCollection::from_leaves(leaves).unwrap();
    let sha = Sha256Alg::new();
    let col_proof = col.prove(5, &[PathStep::field(1)]).unwrap();
    let col_wire = col_proof.to_wire_bytes();
    assert_buffa_wire_parity::<proto::CollectionProof>(&col_wire);
    let decoded_col = decode_collection_proof(&col_wire).unwrap();
    assert_eq!(decoded_col, col_proof);
    assert!(verify_collection_proof(
        col.root_hash(&sha).unwrap(),
        &decoded_col,
        &default_cfg
    ));

    // 3. KeyedMapInclusionProof and all 3 KeyedMapAbsenceProof variants.
    let empty_mm = MerkleMap::empty();
    let empty_abs = empty_mm.prove_absence(&MapKey::Uint(1), &sha).unwrap();
    let empty_abs_wire = empty_abs.to_wire_bytes();
    assert_buffa_wire_parity::<proto::KeyedMapAbsenceProof>(&empty_abs_wire);
    assert_eq!(
        decode_keyed_map_absence_proof(&empty_abs_wire).unwrap(),
        empty_abs
    );
    assert!(verify_keyed_map_absence(
        empty_mm.root_hash(&sha).unwrap(),
        &empty_abs,
        &default_cfg
    ));

    let mut mm = MerkleMap::empty();
    for i in 0..32u64 {
        mm = mm
            .insert(MapKey::Uint(i * 2), FieldValue::Scalar(Scalar::Uint64(i)))
            .unwrap();
    }
    let mm_root = mm.root_hash(&sha).unwrap();
    let inc = mm.prove_inclusion(&MapKey::Uint(10), &sha).unwrap();
    let inc_wire = inc.to_wire_bytes();
    assert_buffa_wire_parity::<proto::KeyedMapInclusionProof>(&inc_wire);
    let decoded_inc = decode_keyed_map_inclusion_proof(&inc_wire).unwrap();
    assert_eq!(decoded_inc, inc);
    assert!(verify_keyed_map_inclusion(
        mm_root,
        &decoded_inc,
        &default_cfg
    ));

    for probe in [1u64, 3, 5, 7, 9, 999] {
        let abs = mm.prove_absence(&MapKey::Uint(probe), &sha).unwrap();
        let abs_wire = abs.to_wire_bytes();
        assert_buffa_wire_parity::<proto::KeyedMapAbsenceProof>(&abs_wire);
        let decoded_abs = decode_keyed_map_absence_proof(&abs_wire).unwrap();
        assert_eq!(decoded_abs, abs);
        assert!(verify_keyed_map_absence(
            mm_root,
            &decoded_abs,
            &default_cfg
        ));
    }

    // 4. All 3 MapFieldAbsenceProof variants + CutCommitment + all 3 CutWindowedWashoutProof variants.
    let mut inline_packed = Vec::new();
    for (lo, hi) in [(10u64, 20u64), (100u64, 120u64)] {
        inline_packed.extend_from_slice(&lo.to_le_bytes());
        inline_packed.extend_from_slice(&hi.to_le_bytes());
    }
    let mut big_packed = Vec::new();
    for i in 0u64..40 {
        let lo = i * 100;
        let hi = lo + 10;
        big_packed.extend_from_slice(&lo.to_le_bytes());
        big_packed.extend_from_slice(&hi.to_le_bytes());
    }
    let entry_small = ProtoNode::with_chunk_config(
        protoarc_rule::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([
            (
                CONCEPT_ENTRY_COUNT_FIELD,
                FieldValue::Scalar(Scalar::Uint64(2)),
            ),
            (
                CONCEPT_ENTRY_INTERVALS_FIELD,
                FieldValue::Bytes(Bytes::from(inline_packed)),
            ),
        ]),
        Vec::new(),
        cfg,
    )
    .unwrap();
    let entry_big = ProtoNode::with_chunk_config(
        protoarc_rule::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([
            (
                CONCEPT_ENTRY_COUNT_FIELD,
                FieldValue::Scalar(Scalar::Uint64(40)),
            ),
            (
                CONCEPT_ENTRY_INTERVALS_FIELD,
                FieldValue::Bytes(Bytes::from(big_packed)),
            ),
        ]),
        Vec::new(),
        cfg,
    )
    .unwrap();
    let mut radix_entries = MerkleMap::empty();
    radix_entries = radix_entries
        .insert(
            MapKey::String("c:small".into()),
            FieldValue::Message(NodeRef::Hot(Arc::new(entry_small))),
        )
        .unwrap();
    radix_entries = radix_entries
        .insert(
            MapKey::String("c:big".into()),
            FieldValue::Message(NodeRef::Hot(Arc::new(entry_big))),
        )
        .unwrap();
    let bucket_radix = ProtoNode::with_config_and_scheme(
        protoarc_rule::NodeKind::Message,
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        BTreeMap::from([(
            DERIVED_INDEX_ENTRIES_FIELD,
            FieldValue::MerkleMap(Arc::new(radix_entries)),
        )]),
        Vec::new(),
        cfg,
    )
    .unwrap();
    let bucket_empty = ProtoNode::with_chunk_config(
        protoarc_rule::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::new(),
        Vec::new(),
        cfg,
    )
    .unwrap();
    let bucket_inline = ProtoNode::with_chunk_config(
        protoarc_rule::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([(
            DERIVED_INDEX_ENTRIES_FIELD,
            FieldValue::map(BTreeMap::from([(
                MapKey::String("c:only".into()),
                FieldValue::Scalar(Scalar::Uint64(1)),
            )])),
        )]),
        Vec::new(),
        cfg,
    )
    .unwrap();

    let dir_arc = ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 16 },
            BTreeMap::from([(
                DERIVED_INDEX_DIR_FIELD,
                FieldValue::map(BTreeMap::from([
                    (
                        MapKey::String("idx_radix".into()),
                        FieldValue::Message(NodeRef::Hot(Arc::new(bucket_radix))),
                    ),
                    (
                        MapKey::String("idx_empty".into()),
                        FieldValue::Message(NodeRef::Hot(Arc::new(bucket_empty))),
                    ),
                    (
                        MapKey::String("idx_inline".into()),
                        FieldValue::Message(NodeRef::Hot(Arc::new(bucket_inline))),
                    ),
                ])),
            )]),
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ));

    let map_absence_cases = [
        ("idx_empty", "missing"),  // FieldAbsent
        ("idx_inline", "missing"), // EntryAbsent
        ("idx_radix", "missing"),  // MapCollectionAbsent
    ];
    for (idx, key) in map_absence_cases {
        let mfa = dir_arc
            .prove_map_absence(
                &protoarc_rule::derived_index_entries_map_path(idx),
                &MapKey::String(key.into()),
                &Sha256Alg::new(),
            )
            .unwrap();
        let mfa_wire = mfa.to_wire_bytes();
        assert_buffa_wire_parity::<proto::MapFieldAbsenceProof>(&mfa_wire);
        let decoded_mfa = decode_map_field_absence_proof(&mfa_wire).unwrap();
        assert_eq!(decoded_mfa, mfa);
        assert!(verify_map_field_absence(
            dir_arc.tree_hash(),
            &decoded_mfa,
            &cfg
        ));
    }

    let cut = CutCommitment {
        cut_sequence: 42,
        state_root: TreeHash::sha256([0xAA; 32]),
        derived_index_root: dir_arc.tree_hash(),
        schema_digest: [0xBB; 32],
    };
    let cut_wire = cut.to_wire_bytes();
    assert_buffa_wire_parity::<proto::CutCommitment>(&cut_wire);
    assert_eq!(decode_cut_commitment(&cut_wire).unwrap(), cut);
    let cut_digest = compute_cut_commitment(&cut).unwrap();

    // All 3 CutWindowedWashoutProof arms: ConceptAbsent, DisjointIntervals, DisjointIntervalRange.
    let w_absent = CutWindowedWashoutProof::ConceptAbsent(
        dir_arc
            .prove_map_absence(
                &protoarc_rule::derived_index_entries_map_path("idx_radix"),
                &MapKey::String("c:none".into()),
                &Sha256Alg::new(),
            )
            .unwrap(),
    );
    let w_inline = CutWindowedWashoutProof::DisjointIntervals(
        dir_arc
            .prove(&protoarc_rule::derived_index_intervals_path(
                "idx_radix",
                "c:small",
            ))
            .unwrap(),
    );
    let w_range = CutWindowedWashoutProof::DisjointIntervalRange(
        dir_arc
            .prove_byte_range_with(
                &protoarc_rule::derived_index_intervals_path("idx_radix", "c:big"),
                ByteRange::bounded(16 * 5, 16 * 7),
                &Sha256Alg::new(),
            )
            .unwrap(),
    );

    for (concept, win_lo, win_hi, proof) in [
        ("c:none", 25u64, 90u64, w_absent),
        ("c:small", 25u64, 90u64, w_inline),
        ("c:big", 520u64, 590u64, w_range),
    ] {
        let wire = proof.to_wire_bytes();
        assert_buffa_wire_parity::<proto::CutWindowedWashoutProof>(&wire);
        let decoded = decode_cut_windowed_washout_proof(&wire).unwrap();
        assert_eq!(decoded, proof);
        assert!(verify_cut_windowed_washout(
            cut_digest,
            &cut,
            "idx_radix",
            concept,
            win_lo,
            win_hi,
            &decoded,
            &cfg
        ));

        let env_wire = ProofEnvelope::CutWindowedWashout(proof).to_wire_bytes();
        assert_buffa_wire_parity::<proto::ProofEnvelope>(&env_wire);
        assert_eq!(
            decode_proof_envelope(&env_wire).unwrap().to_wire_bytes(),
            env_wire
        );
    }
}

#[test]
fn proof_codec_rejects_non_canonical_or_malformed_inputs() {
    // 1. Overlong varint on TreeHash.algorithm_id.
    let mut bad_varint = vec![0x08, 0x81, 0x00, 0x12, 32];
    bad_varint.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        protoarc_rule::decode_tree_hash_wire(&bad_varint),
        Err(RuleError::NonCanonicalVarint)
    );

    // 2. Wrong digest length.
    let mut short_digest = vec![0x08, 0x01, 0x12, 31];
    short_digest.extend_from_slice(&[0u8; 31]);
    assert_eq!(
        protoarc_rule::decode_tree_hash_wire(&short_digest),
        Err(RuleError::InvalidDigestLength {
            expected: 32,
            got: 31
        })
    );

    // 3. Unknown field number in TreeHash.
    let mut unknown_field = protoarc_rule::encode_tree_hash_wire(&TreeHash::with_algorithm_id(
        AlgorithmId::SHA256,
        [1u8; 32],
    ));
    unknown_field.extend_from_slice(&[0x18, 0x01]);
    assert_eq!(
        protoarc_rule::decode_tree_hash_wire(&unknown_field),
        Err(RuleError::InvalidFieldNumber(3))
    );

    // 4. Unsupported ProofEnvelope version.
    let bad_env = vec![0x08, 0x02];
    assert_eq!(
        decode_proof_envelope(&bad_env),
        Err(RuleError::UnsupportedFormatVersion { version: 2 })
    );

    // 5. Truncated FieldProof.
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(7)))]),
        Vec::new(),
    )));
    let valid = arc.prove(&FieldPath::fields(&[1])).unwrap().to_wire_bytes();
    assert!(decode_field_proof(&valid[..valid.len() - 1]).is_err());

    // 6. Non-ascending field numbers in WitnessNode.untouched_fields.
    let bad_wn = proto::WitnessNode {
        node_kind: 0,
        untouched_fields: vec![
            proto::FieldEntry {
                field_number: 5,
                value: buffa::MessageField::some(proto::ProofValue {
                    kind: Some(proto::proof_value::Kind::Scalar(Box::new(
                        proto::ScalarValue {
                            value: Some(proto::scalar_value::Value::Uint64Val(1)),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
                ..Default::default()
            },
            proto::FieldEntry {
                field_number: 2,
                value: buffa::MessageField::some(proto::ProofValue {
                    kind: Some(proto::proof_value::Kind::Scalar(Box::new(
                        proto::ScalarValue {
                            value: Some(proto::scalar_value::Value::Uint64Val(2)),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        protoarc_rule::decode_witness_node(&buffa::Message::encode_to_vec(&bad_wn)),
        Err(RuleError::NonAscendingFieldNumber { prev: 5, got: 2 })
    );

    // 7. Non-canonical WitnessElementInsertAfter (has_after_index=false with non-zero after_index).
    let bad_insert_after = proto::WitnessNode {
        node_kind: 0,
        edited_fields: vec![proto::WitnessFieldEditEntry {
            field_number: 1,
            edit: buffa::MessageField::some(proto::WitnessFieldEdit {
                kind: Some(proto::witness_field_edit::Kind::Repeated(Box::new(
                    proto::WitnessRepeatedEdit {
                        old_len: 1,
                        edits: vec![proto::WitnessElementEdit {
                            kind: Some(proto::witness_element_edit::Kind::InsertAfter(Box::new(
                                proto::WitnessElementInsertAfter {
                                    has_after_index: false,
                                    after_index: 3,
                                    new_value: buffa::MessageField::some(proto::ProofValue {
                                        kind: Some(proto::proof_value::Kind::Scalar(Box::new(
                                            proto::ScalarValue {
                                                value: Some(proto::scalar_value::Value::Uint64Val(
                                                    9,
                                                )),
                                                ..Default::default()
                                            },
                                        ))),
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        protoarc_rule::decode_witness_node(&buffa::Message::encode_to_vec(&bad_insert_after)),
        Err(RuleError::WitnessMismatch)
    );

    // 8. WitnessNode recursion depth exceeding DEFAULT_MAX_DECODE_DEPTH.
    let mut deep = proto::WitnessNode {
        node_kind: 0,
        ..Default::default()
    };
    for _ in 0..=protoarc_rule::DEFAULT_MAX_DECODE_DEPTH {
        deep = proto::WitnessNode {
            node_kind: 0,
            edited_fields: vec![proto::WitnessFieldEditEntry {
                field_number: 1,
                edit: buffa::MessageField::some(proto::WitnessFieldEdit {
                    kind: Some(proto::witness_field_edit::Kind::Descend(Box::new(deep))),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
    }
    assert_eq!(
        protoarc_rule::decode_witness_node(&buffa::Message::encode_to_vec(&deep)),
        Err(RuleError::MaxDepthExceeded(
            protoarc_rule::DEFAULT_MAX_DECODE_DEPTH
        ))
    );
}

#[test]
fn keyed_map_update_witness_node_and_cut_transition_match_buffa() {
    use protoarc_rule::{
        HasherAlg, KeyedMapSiblingProof, KeyedMapUpdateWitness, ProofValue, WitnessElementEdit,
        WitnessFieldEdit, WitnessMapEdit, WitnessNode, decode_cut_transition_journal,
        decode_cut_transition_witness, decode_keyed_map_update_witness, decode_witness_node,
        verify_and_update_batch_tree, verify_and_update_radix16_v1, verify_cut_transition,
    };
    use protoarc_tree::{
        CommittedDerivedIndex, DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec,
    };

    let cfg = provisional_chunk_config();
    let algs: [&dyn HasherAlg; 3] = [&Sha256Alg::new(), &Blake3Alg::new(), &Keccak256Alg::new()];

    // 1. KeyedMapUpdateWitness across insert, overwrite, removal with SingleLeaf/InternalSlots
    //    collapse, and explicit MultiLeaf sibling proof across all 3 hash algorithms.
    let mut mm = MerkleMap::empty();
    for i in 0..48u64 {
        mm = mm
            .insert(
                MapKey::String(format!("k:{i:03}")),
                FieldValue::Scalar(Scalar::Uint64(i * 10)),
            )
            .unwrap();
    }
    // Also a small 2-key map to exercise SingleLeaf collapse on removal.
    let mm2 = MerkleMap::empty()
        .insert(MapKey::Int(1), FieldValue::Scalar(Scalar::Int64(10)))
        .unwrap()
        .insert(MapKey::Int(2), FieldValue::Scalar(Scalar::Int64(20)))
        .unwrap();

    for alg in algs {
        // Insert, update, remove on 48-key map.
        let r0 = mm.promoted_root_hash(alg).unwrap();
        let w_ins = mm
            .witness_update(
                &MapKey::String("k:new".into()),
                Some(&FieldValue::Scalar(Scalar::Uint64(999))),
                alg,
            )
            .unwrap();
        let w_upd = mm
            .witness_update(
                &MapKey::String("k:007".into()),
                Some(&FieldValue::Scalar(Scalar::Uint64(777))),
                alg,
            )
            .unwrap();
        let w_rem = mm
            .witness_update(&MapKey::String("k:012".into()), None, alg)
            .unwrap();
        for w in [&w_ins, &w_upd, &w_rem] {
            let wire = w.to_wire_bytes();
            assert_buffa_wire_parity::<proto::KeyedMapUpdateWitness>(&wire);
            let dec = decode_keyed_map_update_witness(&wire).unwrap();
            assert_eq!(dec, *w);
            assert!(verify_and_update_radix16_v1(r0, &dec, &cfg).is_ok());
        }

        // 2 -> 1 removal producing KeyedMapSiblingProof::SingleLeaf.
        let r2 = mm2.promoted_root_hash(alg).unwrap();
        let w_collapse = mm2.witness_update(&MapKey::Int(1), None, alg).unwrap();
        assert!(matches!(
            w_collapse.sibling_proof,
            Some(KeyedMapSiblingProof::SingleLeaf(_))
        ));
        let wire = w_collapse.to_wire_bytes();
        assert_buffa_wire_parity::<proto::KeyedMapUpdateWitness>(&wire);
        let dec = decode_keyed_map_update_witness(&wire).unwrap();
        assert_eq!(dec, w_collapse);
        let (r1_computed, _, len1) = verify_and_update_radix16_v1(r2, &dec, &cfg).unwrap();
        assert_eq!(len1, 1);
        assert_eq!(
            r1_computed,
            mm2.remove(&MapKey::Int(1)).promoted_root_hash(alg).unwrap()
        );

        // Synthetic KeyedMapSiblingProof::InternalSlots and MultiLeaf wire parity checks.
        let d1 = TreeHash::with_algorithm_id(alg.algorithm_id(), [0x11; 32]);
        let d2 = TreeHash::with_algorithm_id(alg.algorithm_id(), [0x22; 32]);
        for sib in [
            KeyedMapSiblingProof::InternalSlots(BTreeMap::from([(2u32, d1), (17u32, d2)])),
            KeyedMapSiblingProof::MultiLeaf(BTreeMap::from([
                (MapKey::Uint(1), ProofValue::Scalar(Scalar::Uint64(10))),
                (MapKey::Uint(2), ProofValue::Scalar(Scalar::Uint64(20))),
            ])),
        ] {
            let w_syn = KeyedMapUpdateWitness {
                key: MapKey::Uint(99),
                old_value: Some(ProofValue::Scalar(Scalar::Uint64(99))),
                new_value: None,
                sibling_entries: BTreeMap::new(),
                steps: Vec::new(),
                old_len: 3,
                old_inner_root: Some(d1),
                sibling_proof: Some(sib),
            };
            let wire = w_syn.to_wire_bytes();
            assert_buffa_wire_parity::<proto::KeyedMapUpdateWitness>(&wire);
            assert_eq!(decode_keyed_map_update_witness(&wire).unwrap(), w_syn);
        }
    }

    // 2. WitnessNode covering Leaf, Descend, Repeated (all 4 element edits including
    //    InsertAfter(None) and InsertAfter(Some)), Map (all 4 map edits), and MapCollection.
    let child_old = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(1)))]),
        Vec::new(),
    );
    let child_new = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(2)))]),
        Vec::new(),
    );
    let sub_wn = ProtoArc::from_node(Arc::new(child_old))
        .build_transition_witness(&ProtoArc::from_node(Arc::new(child_new)), &Sha256Alg::new())
        .unwrap();
    let rich_wn = WitnessNode {
        kind: protoarc_rule::NodeKind::Message,
        untouched_fields: BTreeMap::from([(1u32, ProofValue::Scalar(Scalar::Bool(true)))]),
        edited_fields: BTreeMap::from([
            (
                2u32,
                WitnessFieldEdit::Leaf {
                    old: Some(ProofValue::StringInline("before".into())),
                    new: Some(ProofValue::StringInline("after".into())),
                },
            ),
            (3u32, WitnessFieldEdit::Descend(sub_wn.clone())),
            (
                4u32,
                WitnessFieldEdit::Repeated {
                    old_len: 3,
                    untouched: BTreeMap::from([(0usize, ProofValue::Scalar(Scalar::Int32(10)))]),
                    edits: vec![
                        WitnessElementEdit::InsertAfter {
                            after_index: None,
                            new: ProofValue::Scalar(Scalar::Int32(5)),
                        },
                        WitnessElementEdit::Replace {
                            index: 1,
                            old: ProofValue::Scalar(Scalar::Int32(20)),
                            new: ProofValue::Scalar(Scalar::Int32(25)),
                        },
                        WitnessElementEdit::InsertAfter {
                            after_index: Some(1),
                            new: ProofValue::Scalar(Scalar::Int32(26)),
                        },
                        WitnessElementEdit::Remove {
                            index: 2,
                            old: ProofValue::Scalar(Scalar::Int32(30)),
                        },
                    ],
                },
            ),
            (
                5u32,
                WitnessFieldEdit::Map {
                    untouched: BTreeMap::from([(
                        MapKey::String("keep".into()),
                        ProofValue::Scalar(Scalar::Uint64(1)),
                    )]),
                    edits: BTreeMap::from([
                        (
                            MapKey::String("add".into()),
                            WitnessMapEdit::Insert {
                                new: ProofValue::Scalar(Scalar::Uint64(2)),
                            },
                        ),
                        (
                            MapKey::String("del".into()),
                            WitnessMapEdit::Remove {
                                old: ProofValue::Scalar(Scalar::Uint64(3)),
                            },
                        ),
                        (
                            MapKey::String("mod".into()),
                            WitnessMapEdit::Replace {
                                old: ProofValue::Scalar(Scalar::Uint64(4)),
                                new: ProofValue::Scalar(Scalar::Uint64(5)),
                            },
                        ),
                        (
                            MapKey::String("sub".into()),
                            WitnessMapEdit::Descend(sub_wn),
                        ),
                    ]),
                },
            ),
            (
                6u32,
                WitnessFieldEdit::MapCollection {
                    updates: vec![
                        mm.witness_update(
                            &MapKey::String("k:000".into()),
                            Some(&FieldValue::Scalar(Scalar::Uint64(1234))),
                            &Sha256Alg::new(),
                        )
                        .unwrap(),
                    ],
                },
            ),
        ]),
        unknown: vec![UnknownField::new(99, WireType::Varint, vec![7])],
    };
    let rich_wn_wire = rich_wn.to_wire_bytes();
    assert_buffa_wire_parity::<proto::WitnessNode>(&rich_wn_wire);
    assert_eq!(decode_witness_node(&rich_wn_wire).unwrap(), rich_wn);

    // 3. Full CutTransitionWitness + CutTransitionJournal + ProofEnvelope::CutTransition
    //    across SHA-256, BLAKE3, and Keccak-256 with sparse Radix16V1 state + derived index.
    let schema_digest = [0x77u8; 32];
    let specs = [DeclaredDerivedIndexSpec::new(
        "by_cat",
        FieldPath::fields(&[1]),
        DeclaredDerivedIndexKind::CumulativeCount,
        1,
    )];
    let build_state = |n: u64| -> ProtoArc {
        let mut entries = Vec::with_capacity(n as usize);
        for i in 0..n {
            let rec = ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1, FieldValue::string(format!("cat:{}", i % 10)))]),
                Vec::new(),
            );
            entries.push((
                MapKey::String(format!("r:{i:04}")),
                FieldValue::Message(NodeRef::Hot(Arc::new(rec))),
            ));
        }
        let map = MerkleMap::from_entries_with_chunk_config(entries, cfg).unwrap();
        ProtoArc::from_node(Arc::new(
            ProtoNode::with_config_and_scheme(
                protoarc_rule::NodeKind::Message,
                RedactionMode::None,
                MapScheme::Radix16V1 { threshold: 0 },
                BTreeMap::from([(1, FieldValue::MerkleMap(Arc::new(map)))]),
                Vec::new(),
                cfg,
            )
            .unwrap(),
        ))
    };
    let s0 = build_state(64);
    let s1 = build_state(65);

    for alg in algs {
        let idx0 =
            CommittedDerivedIndex::build_with_config(&s0, &specs, schema_digest, 1, cfg, alg)
                .unwrap();
        let (idx1, mut w) = idx0.build_transition_witness(&s0, &s1, alg).unwrap();
        // Verify sparse MapCollection witness was emitted (not an opaque Leaf).
        assert!(matches!(
            w.state_witness.edited_fields.get(&1),
            Some(WitnessFieldEdit::MapCollection { updates }) if updates.len() == 1
        ));
        w = w
            .with_pre_state_read(
                s0.prove_with(
                    &FieldPath::new(vec![
                        PathStep::key(1, MapKey::String("r:0000".into())),
                        PathStep::field(1),
                    ]),
                    alg,
                )
                .unwrap(),
            )
            .with_post_state_read(
                s1.prove_with(
                    &FieldPath::new(vec![
                        PathStep::key(1, MapKey::String("r:0064".into())),
                        PathStep::field(1),
                    ]),
                    alg,
                )
                .unwrap(),
            )
            .with_pre_index_read(idx0.prove_inclusion_with("by_cat", "cat:4", alg).unwrap())
            .with_post_index_read(idx1.prove_inclusion_with("by_cat", "cat:4", alg).unwrap())
            .with_pre_index_absence(
                idx0.prove_absence_with("by_cat", "cat:missing", alg)
                    .unwrap(),
            );

        let w_wire = w.to_wire_bytes();
        assert_buffa_wire_parity::<proto::CutTransitionWitness>(&w_wire);
        let decoded_w = decode_cut_transition_witness(&w_wire).unwrap();
        assert_eq!(decoded_w, w);

        let journal = verify_cut_transition(&decoded_w, &cfg).unwrap();
        assert_eq!(journal.prev_cut_digest, idx0.cut_digest().unwrap());
        assert_eq!(journal.next_cut_digest, idx1.cut_digest().unwrap());
        assert_eq!(
            verify_and_update_batch_tree(
                s0.root_hash(alg).unwrap(),
                &decoded_w.state_witness,
                &cfg
            )
            .unwrap(),
            s1.root_hash(alg).unwrap()
        );

        let j_wire = journal.to_wire_bytes();
        assert_buffa_wire_parity::<proto::CutTransitionJournal>(&j_wire);
        assert_eq!(decode_cut_transition_journal(&j_wire).unwrap(), journal);

        let env_wire = ProofEnvelope::CutTransition(w).to_wire_bytes();
        assert_buffa_wire_parity::<proto::ProofEnvelope>(&env_wire);
        assert_eq!(
            decode_proof_envelope(&env_wire).unwrap().to_wire_bytes(),
            env_wire
        );
    }
}
