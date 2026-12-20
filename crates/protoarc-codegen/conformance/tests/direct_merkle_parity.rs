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
