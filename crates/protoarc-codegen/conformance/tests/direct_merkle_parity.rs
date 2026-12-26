// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use protoarc_codegen_conformance::CONFORMANCE_FDS_BYTES;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_codegen_conformance::generated::protoarc::v04::conformance::{
    NestedNote, PatientRecord, Severity, patient_record::Contact,
};
use protoarc_codegen_conformance::protoarc_compiled_merkle::{
    EhrPatientRecordMerkle, PatientRecordMerkle,
};
use protoarc_tree::{
    CommittedProtoArc, MAP_COLLECTION_THRESHOLD, MapScheme, ProjectionMask, RedactionMode,
    Sha256Alg, TreeHash, verify_proof,
};

fn wire_reference_root(fds_bytes: &[u8], full_name: &str, wire: &[u8]) -> TreeHash {
    let pool = DescriptorPool::decode(fds_bytes).expect("decode FDS");
    let desc = pool.message_by_name(full_name).expect("message descriptor");
    let arc_v1 =
        protoarc_wire::from_wire(&pool, desc, wire, RedactionMode::None).expect("from_wire");
    let v2 = arc_v1
        .root()
        .with_map_scheme(MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        })
        .expect("with_map_scheme");
    protoarc_tree::ProtoArc::from_node(std::sync::Arc::new(v2))
        .root_hash(&Sha256Alg::default())
        .expect("root_hash")
}

#[test]
fn direct_merkle_matches_wire_across_all_presence_oneof_map_and_float_edge_cases() {
    // 1. Default empty record
    let empty = PatientRecord::default();
    let m_empty = PatientRecordMerkle::from_flat(&empty);
    assert_eq!(
        m_empty.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.v04.conformance.PatientRecord",
            &empty.encode_to_vec()
        )
    );

    // 2. Negative zero (-0.0), NaN, explicit-presence defaults Some("") / Some(0),
    //    inline maps (<= 16), promoted Radix16V1 maps (> 16), chunked >4 KiB bytes,
    //    repeated messages, and oneof variants (including default "" and Message arm).
    for map_len in [0usize, 1, 16, 17, 64] {
        for score in [0.0_f64, -0.0_f64, f64::NAN, std::f64::consts::PI] {
            for contact in [
                None,
                Some(Contact::Email(String::new())),
                Some(Contact::Phone("+1-555-0100".into())),
                Some(Contact::Guardian(Box::new(NestedNote {
                    author: "Dr. Smith".into(),
                    timestamp: 1_700_000_000,
                    tag: Some(String::new()),
                    ..Default::default()
                }))),
            ] {
                let mut med_doses = buffa::__private::HashMap::default();
                let mut events = buffa::__private::HashMap::default();
                for i in 0..map_len {
                    med_doses.insert(
                        format!("med_{i:03}"),
                        if i == 0 { 0 } else { i as i64 * 10 },
                    );
                    events.insert(
                        i as i64,
                        NestedNote {
                            author: if i % 2 == 0 {
                                String::new()
                            } else {
                                format!("author_{i}")
                            },
                            timestamp: i as i64,
                            tag: if i % 3 == 0 {
                                Some(String::new())
                            } else {
                                None
                            },
                            ..Default::default()
                        },
                    );
                }

                let mut rec = PatientRecord {
                    patient_id: "pat-001".into(),
                    age: 0, // implicit default omitted
                    sequence: 42,
                    active: true,
                    score,
                    raw_payload: (0..9000).map(|b| (b % 251) as u8).collect(), // > 4 KiB chunked
                    severity: buffa::EnumValue::from(Severity::SEVERITY_HIGH),
                    middle_name: Some(String::new()), // explicit presence with default value!
                    risk_tier: Some(0),               // explicit presence with default value!
                    primary_note: buffa::MessageField::some(NestedNote::default()), // empty present sub-msg!
                    diagnoses: vec!["".into(), "I10".into()],
                    notes: vec![
                        NestedNote::default(),
                        NestedNote {
                            author: "Nurse".into(),
                            timestamp: 99,
                            tag: Some("urgent".into()),
                            ..Default::default()
                        },
                    ],
                    med_doses,
                    events,
                    codes: [(0u32, String::new()), (7u32, "ok".into())]
                        .into_iter()
                        .collect(),
                    flags: [(false, vec![]), (true, vec![1u8, 2, 3])]
                        .into_iter()
                        .collect(),
                    contact,
                    ..Default::default()
                };
                rec.__buffa_unknown_fields.push(buffa::UnknownField {
                    number: 999,
                    data: buffa::UnknownFieldData::Varint(123456),
                });

                let wire = rec.encode_to_vec();
                let expected = wire_reference_root(
                    CONFORMANCE_FDS_BYTES,
                    "protoarc.v04.conformance.PatientRecord",
                    &wire,
                );
                let merkle = PatientRecordMerkle::from_flat(&rec);
                let got = merkle.root().unwrap();
                assert_eq!(
                    got,
                    expected,
                    "root mismatch for map_len={map_len}, score_bits={:#x}",
                    score.to_bits()
                );

                // Verify generated FieldProof against reference root!
                let mut mask = ProjectionMask::new();
                mask.fields.insert(6, None);
                if map_len > 0 {
                    mask.fields.insert(13, None);
                }
                for proof in merkle.prove(&mask).unwrap() {
                    assert!(verify_proof(expected, &proof, RedactionMode::None));
                }
            }
        }
    }
}

#[test]
fn direct_merkle_opensafely_edition2023_parity() {
    let mut rec = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: "NHS-99".into(),
            version: 0,
            age_band: 3,
            region_id: 0,
            public_blob: vec![],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "C".into(),
            notes: vec![0xab; 12_000],
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..40 {
        rec.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: "318412002".into(),
                amount_cents: (i as i64) * 50,
                memo: vec![i as u8; 512],
                issued_on: "2025-05-01".into(),
                ..Default::default()
            },
        );
        rec.clinical_events.insert(
            format!("e_{i:04}"),
            ClinicalEvent {
                snomed_code: "195967001".into(),
                value_scaled: 0,
                body: vec![],
                ..Default::default()
            },
        );
    }

    let expected = wire_reference_root(
        CONFORMANCE_FDS_BYTES,
        "protoarc.opensafely.EhrPatientRecord",
        &rec.encode_to_vec(),
    );
    let m = EhrPatientRecordMerkle::from_flat(&rec);
    assert_eq!(m.root().unwrap(), expected);
}

#[test]
fn merkle_patch_cached_arc_proto3_zero_reset_matches_wire_and_fresh_rebuild() {
    use protoarc_codegen_conformance::protoarc_compiled_flat::PatientRecordEdit;
    use protoarc_tree::ProtoArcValue;

    let mut rec = PatientRecord {
        patient_id: "pat-77".into(),
        age: 45,
        sequence: 99,
        active: true,
        score: 3.25,
        raw_payload: vec![1, 2, 3, 4],
        severity: buffa::EnumValue::from(Severity::SEVERITY_HIGH),
        middle_name: Some(String::new()),
        risk_tier: Some(7),
        ..Default::default()
    };
    let mut merkle = PatientRecordMerkle::from_flat(&rec);
    // Warm `cached_arc` and `cached_root` before applying incremental edits!
    let _initial_root = merkle.root().unwrap();

    // Reset implicit-presence proto3 fields back to their zero defaults via incremental edits.
    for (edit, apply_flat) in [
        (
            PatientRecordEdit::SetAge(0),
            Box::new(|r: &mut PatientRecord| r.age = 0) as Box<dyn FnOnce(&mut PatientRecord)>,
        ),
        (
            PatientRecordEdit::SetSequence(0),
            Box::new(|r: &mut PatientRecord| r.sequence = 0),
        ),
        (
            PatientRecordEdit::SetActive(false),
            Box::new(|r: &mut PatientRecord| r.active = false),
        ),
        (
            PatientRecordEdit::SetScore(0.0),
            Box::new(|r: &mut PatientRecord| r.score = 0.0),
        ),
        (
            PatientRecordEdit::SetPatientId(String::new()),
            Box::new(|r: &mut PatientRecord| r.patient_id.clear()),
        ),
        (
            PatientRecordEdit::SetRawPayload(vec![]),
            Box::new(|r: &mut PatientRecord| r.raw_payload.clear()),
        ),
        (
            PatientRecordEdit::SetSeverity(buffa::EnumValue::from(Severity::SEVERITY_UNSPECIFIED)),
            Box::new(|r: &mut PatientRecord| {
                r.severity = buffa::EnumValue::from(Severity::SEVERITY_UNSPECIFIED)
            }),
        ),
        // Explicit-presence field set to `Some(0)` MUST remain present (distinct from `None`!).
        (
            PatientRecordEdit::SetRiskTier(0),
            Box::new(|r: &mut PatientRecord| r.risk_tier = Some(0)),
        ),
    ] {
        merkle.apply(edit).expect("incremental apply");
        apply_flat(&mut rec);

        let patched_root = merkle.root().unwrap();
        let fresh_root = PatientRecordMerkle::from_flat(&rec).root().unwrap();
        let wire_root = wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.v04.conformance.PatientRecord",
            &rec.encode_to_vec(),
        );
        assert_eq!(patched_root, fresh_root, "patched vs fresh Merkle root");
        assert_eq!(patched_root, wire_root, "patched vs canonical wire root");
    }
}

#[test]
fn codegen_08_submessage_sharing_radix16_select_and_patch_tree_parity() {
    use std::sync::Arc;

    use protoarc_codegen_conformance::protoarc_compiled_flat::{
        ConfidentialSectionEdit, MedicationLineEdit, NestedNoteEdit, PatientHeaderEdit,
        PatientRecordEdit,
    };
    use protoarc_tree::{
        ByteRange, Bytes, FieldPath, FieldValue, MapKey, Mask, NodeRef, PatchTree, PathStep,
        ProtoArcValue, verify_and_update_field_byte_range, verify_field_byte_range_proof,
    };

    let mut rec = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: "NHS-0800".into(),
            version: 1,
            age_band: 3,
            region_id: 9,
            public_blob: vec![0x11; 256],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "CANARY-V1".into(),
            notes: (0..65_536).map(|i| (i % 251) as u8).collect(),
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..40 {
        rec.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: "318412002".into(),
                amount_cents: (i as i64) * 100,
                memo: vec![i as u8; 5_000], // > 4 KiB chunked memo per entry!
                issued_on: "2026-12-01".into(),
                ..Default::default()
            },
        );
    }

    let mut ehr = EhrPatientRecordMerkle::from_flat(&rec);
    let _root0 = ehr.root().unwrap();

    let arc0 = ehr.as_arc().unwrap().clone();
    let conf_node_0 = match arc0.root().get_field(4).unwrap() {
        FieldValue::Message(NodeRef::Hot(c)) => Arc::clone(c),
        other => panic!("expected hot confidential sub-node, got {other:?}"),
    };
    let notes_ptr_0 = match conf_node_0.get_field(2).unwrap() {
        FieldValue::Bytes(b) => b.as_ptr(),
        other => panic!("expected Bytes in confidential.notes, got {other:?}"),
    };
    let meds_mm_0 = match arc0.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => Arc::clone(mm),
        other => panic!("expected promoted Radix16V1 MerkleMap, got {other:?}"),
    };

    // 1. Sub-message edit on `patient` (`FieldDeltaOp::Nested`) keeps `confidential` `Arc<ProtoNode>`
    //    AND `medications` `Arc<MerkleMap>` pointer-identical!
    let nested_delta = ehr
        .edit_sub_patient(PatientHeaderEdit::SetAgeBand(4))
        .expect("edit_sub_patient");
    rec.patient.get_or_insert_default().age_band = 4;
    assert_eq!(
        ehr.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.opensafely.EhrPatientRecord",
            &rec.encode_to_vec()
        )
    );
    let arc1 = ehr.as_arc().unwrap().clone();
    match arc1.root().get_field(4).unwrap() {
        FieldValue::Message(NodeRef::Hot(c)) => assert!(Arc::ptr_eq(&conf_node_0, c)),
        other => panic!("expected hot confidential sub-node, got {other:?}"),
    }
    match arc1.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => assert!(Arc::ptr_eq(&meds_mm_0, mm)),
        other => panic!("expected shared MerkleMap, got {other:?}"),
    }

    let mut pre_rec = rec.clone();
    pre_rec.patient.get_or_insert_default().age_band = 3;
    let mut replica = EhrPatientRecordMerkle::from_flat(&pre_rec);
    let _ = replica.root().unwrap();
    replica
        .apply_delta(&nested_delta)
        .expect("apply Nested delta");
    assert_eq!(replica.root().unwrap(), ehr.root().unwrap());

    // 2. Editing `confidential.canary` preserves the 64 KiB `confidential.notes` `Bytes` pointer
    //    (and its cached 4 KiB chunk-tree leaf digest!) AND `patient` + `medications`!
    let patient_node_1 = match arc1.root().get_field(1).unwrap() {
        FieldValue::Message(NodeRef::Hot(c)) => Arc::clone(c),
        _ => unreachable!(),
    };
    ehr.edit_sub_confidential(ConfidentialSectionEdit::SetCanary("CANARY-V2".into()))
        .expect("edit_sub_confidential");
    rec.confidential.get_or_insert_default().canary = "CANARY-V2".into();
    assert_eq!(
        ehr.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.opensafely.EhrPatientRecord",
            &rec.encode_to_vec()
        )
    );
    let arc2 = ehr.as_arc().unwrap().clone();
    match arc2.root().get_field(1).unwrap() {
        FieldValue::Message(NodeRef::Hot(c)) => assert!(Arc::ptr_eq(&patient_node_1, c)),
        _ => unreachable!(),
    }
    match arc2.root().get_field(4).unwrap() {
        FieldValue::Message(NodeRef::Hot(c)) => match c.get_field(2).unwrap() {
            FieldValue::Bytes(b) => assert_eq!(b.as_ptr(), notes_ptr_0),
            _ => unreachable!(),
        },
        _ => unreachable!(),
    }

    // 3. Editing one entry inside the 40-entry `Radix16V1` `medications` map shares `patient`,
    //    `confidential`, untouched map entries (`m_0000`), AND `"m_0007"`'s 5 KiB `memo` `Bytes`!
    let m0_before = match meds_mm_0
        .get_checked(&MapKey::String("m_0000".into()))
        .unwrap()
        .unwrap()
    {
        FieldValue::Message(NodeRef::Hot(c)) => Arc::clone(c),
        _ => unreachable!(),
    };
    let m7_memo_ptr_before = match meds_mm_0
        .get_checked(&MapKey::String("m_0007".into()))
        .unwrap()
        .unwrap()
    {
        FieldValue::Message(NodeRef::Hot(c)) => match c.get_field(3).unwrap() {
            FieldValue::Bytes(b) => b.as_ptr(),
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    ehr.edit_map_medications(
        &"m_0007".to_string(),
        MedicationLineEdit::SetAmountCents(99_900),
    )
    .expect("edit_map_medications");
    rec.medications.get_mut("m_0007").unwrap().amount_cents = 99_900;
    assert_eq!(
        ehr.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.opensafely.EhrPatientRecord",
            &rec.encode_to_vec()
        )
    );
    let arc3 = ehr.as_arc().unwrap().clone();
    let meds_mm_3 = match arc3.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => mm,
        _ => unreachable!(),
    };
    match meds_mm_3
        .get_checked(&MapKey::String("m_0000".into()))
        .unwrap()
        .unwrap()
    {
        FieldValue::Message(NodeRef::Hot(c)) => assert!(Arc::ptr_eq(&m0_before, c)),
        _ => unreachable!(),
    }
    match meds_mm_3
        .get_checked(&MapKey::String("m_0007".into()))
        .unwrap()
        .unwrap()
    {
        FieldValue::Message(NodeRef::Hot(c)) => match c.get_field(3).unwrap() {
            FieldValue::Bytes(b) => assert_eq!(b.as_ptr(), m7_memo_ptr_before),
            _ => unreachable!(),
        },
        _ => unreachable!(),
    }

    // 4. Sub-value 4 KiB chunk `PatchTree` overwrite + `ByteRange` witness directly on `<Msg>Merkle`!
    let notes_path = FieldPath::fields(&[4, 2]);
    let old_ehr_root = ehr.root().unwrap();
    let witness = ehr
        .witness_byte_range_overwrite(&notes_path, 16_400, Bytes::from_static(b"SUBCHUNK-08"))
        .expect("witness_byte_range_overwrite");
    let mut patch = PatchTree::new();
    patch
        .insert_byte_overwrite(
            notes_path.clone(),
            16_400,
            Bytes::from_static(b"SUBCHUNK-08"),
        )
        .unwrap();
    ehr.apply_patch_tree(&patch).expect("apply_patch_tree");
    rec.confidential.get_or_insert_default().notes[16_400..16_411].copy_from_slice(b"SUBCHUNK-08");

    let new_ehr_root = ehr.root().unwrap();
    assert_eq!(
        new_ehr_root,
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.opensafely.EhrPatientRecord",
            &rec.encode_to_vec()
        )
    );
    assert_eq!(
        verify_and_update_field_byte_range(old_ehr_root, &witness, RedactionMode::None).unwrap(),
        new_ehr_root
    );
    let range_proof = ehr
        .prove_byte_range(&notes_path, ByteRange::bounded(16_400, 16_411))
        .expect("prove_byte_range");
    assert!(verify_field_byte_range_proof(
        new_ehr_root,
        &range_proof,
        RedactionMode::None
    ));
    assert_eq!(
        range_proof.range_proof.extract_bytes().unwrap(),
        b"SUBCHUNK-08"
    );

    // 5. `select_arc` over `Radix16V1` maps via auto-generated `EhrPatientRecordMerkle::field_kind_table()`!
    let sel = ehr
        .select_arc(&Mask::selecting(vec![
            FieldPath::fields(&[1, 1]),
            FieldPath::new(vec![
                PathStep::key(2, MapKey::String("m_0007".into())),
                PathStep::field(2),
            ]),
        ]))
        .expect("select_arc on EhrPatientRecordMerkle");
    let projected = EhrPatientRecordMerkle::from_arc(sel.into_arc()).expect("from_arc");
    assert_eq!(projected.inner.patient.as_ref().unwrap().mrn, "NHS-0800");
    assert!(projected.inner.confidential.is_none());
    assert_eq!(projected.inner.medications.len(), 1);
    assert_eq!(
        projected
            .inner
            .medications
            .get(&"m_0007".to_string())
            .unwrap()
            .amount_cents,
        99_900
    );

    // 6. Repeated & Oneof incremental edits on warm `PatientRecordMerkle` match wire reference!
    let mut pat = PatientRecord {
        patient_id: "pat-08".into(),
        notes: vec![
            NestedNote {
                author: "A".into(),
                timestamp: 1,
                ..Default::default()
            },
            NestedNote {
                author: "B".into(),
                timestamp: 2,
                ..Default::default()
            },
        ],
        contact: Some(Contact::Email("a@example.com".into())),
        ..Default::default()
    };
    let mut pat_m = PatientRecordMerkle::from_flat(&pat);
    let _ = pat_m.root().unwrap();

    pat_m
        .edit_vec_notes(0, NestedNoteEdit::SetAuthor("A-edited".into()))
        .expect("edit_vec_notes");
    pat.notes[0].author = "A-edited".into();
    assert_eq!(
        pat_m.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.v04.conformance.PatientRecord",
            &pat.encode_to_vec()
        )
    );

    pat_m
        .apply(PatientRecordEdit::SetContact(Contact::Guardian(Box::new(
            NestedNote {
                author: "G".into(),
                timestamp: 99,
                ..Default::default()
            },
        ))))
        .expect("SetContact oneof");
    pat.contact = Some(Contact::Guardian(Box::new(NestedNote {
        author: "G".into(),
        timestamp: 99,
        ..Default::default()
    })));
    assert_eq!(
        pat_m.root().unwrap(),
        wire_reference_root(
            CONFORMANCE_FDS_BYTES,
            "protoarc.v04.conformance.PatientRecord",
            &pat.encode_to_vec()
        )
    );
}
