// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential conformance, recursive redaction canary, transactional atomicity,
//! PFD1 strict decoder, and independent generic projection parity suite for `ProtoArc[compiled, flat]`.

#[allow(clippy::all, dead_code, unused_imports)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/buffa_mod.rs"));
}

include!(concat!(env!("OUT_DIR"), "/protoarc_compiled_all.rs"));

/// Compiled `FileDescriptorSet` bytes for `conformance.proto` and `opensafely_fixture.proto`.
pub const CONFORMANCE_FDS_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/conformance.fds"));

#[cfg(test)]
mod tests {
    use buffa::Message as _;
    use buffa_descriptor::DescriptorPool;
    use protoarc_tree::{
        FieldDeltaError, FieldDeltaOp, FieldDeltaV1, FieldValue, ProjectionMask, ProtoArcValue,
        RedactionMode,
    };
    use protoarc_wire::{ExactScheme, from_wire, to_wire_with_scheme};

    use crate::generated::protoarc::opensafely::{
        ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
    };
    use crate::generated::protoarc::v04::conformance::patient_record::Contact;
    use crate::generated::protoarc::v04::conformance::{NestedNote, PatientRecord, Severity};
    use crate::protoarc_compiled_flat::{EhrPatientRecordEdit, NestedNoteEdit, PatientRecordEdit};

    const FDS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/conformance.fds"));

    fn make_record(seed: u64) -> PatientRecord {
        let mut r = PatientRecord::default();
        r.apply(PatientRecordEdit::SetPatientId(format!("pat-{seed}")))
            .unwrap();
        r.apply(PatientRecordEdit::SetAge((seed % 95) as i32))
            .unwrap();
        r.apply(PatientRecordEdit::SetSequence(seed * 17)).unwrap();
        r.apply(PatientRecordEdit::SetActive(seed.is_multiple_of(2)))
            .unwrap();
        r.apply(PatientRecordEdit::SetScore((seed as f64) * 0.25))
            .unwrap();
        r.apply(PatientRecordEdit::SetRawPayload(vec![
            (seed & 0xff) as u8,
            ((seed >> 8) & 0xff) as u8,
        ]))
        .unwrap();
        r.apply(PatientRecordEdit::SetSeverity(if seed.is_multiple_of(3) {
            Severity::SEVERITY_HIGH.into()
        } else {
            Severity::SEVERITY_LOW.into()
        }))
        .unwrap();

        if seed % 2 == 1 {
            r.apply(PatientRecordEdit::SetMiddleName(format!("mid-{seed}")))
                .unwrap();
            r.apply(PatientRecordEdit::SetRiskTier((seed % 5) as i32))
                .unwrap();
        }

        let mut note = NestedNote::default();
        note.apply(NestedNoteEdit::SetAuthor(format!("dr-{}", seed % 7)))
            .unwrap();
        note.apply(NestedNoteEdit::SetTimestamp((seed * 1000) as i64))
            .unwrap();
        if seed.is_multiple_of(3) {
            note.apply(NestedNoteEdit::SetTag("PRIVATE".into()))
                .unwrap();
        }
        r.apply(PatientRecordEdit::SetPrimaryNote(note.clone()))
            .unwrap();

        for i in 0..(seed % 4) {
            r.apply(PatientRecordEdit::PushDiagnoses(format!("dx-{i}-{seed}")))
                .unwrap();
            r.apply(PatientRecordEdit::PushNotes(note.clone())).unwrap();
        }

        r.apply(PatientRecordEdit::UpsertMedDoses(
            "albuterol".into(),
            (seed * 10) as i64,
        ))
        .unwrap();
        r.apply(PatientRecordEdit::UpsertMedDoses(
            format!("med-{}", seed % 5),
            (seed * 3) as i64,
        ))
        .unwrap();
        r.apply(PatientRecordEdit::UpsertEvents(seed as i64, note.clone()))
            .unwrap();
        r.apply(PatientRecordEdit::UpsertCodes(
            (seed % 10) as u32,
            format!("icd-{}", seed % 20),
        ))
        .unwrap();
        r.apply(PatientRecordEdit::UpsertFlags(
            seed.is_multiple_of(2),
            vec![1, 2, (seed & 0xff) as u8],
        ))
        .unwrap();

        match seed % 4 {
            0 => r
                .apply(PatientRecordEdit::SetContact(Contact::Email(format!(
                    "p{seed}@nhs.uk"
                ))))
                .unwrap(),
            1 => r
                .apply(PatientRecordEdit::SetContact(Contact::Phone(format!(
                    "555-{seed:04}"
                ))))
                .unwrap(),
            2 => r
                .apply(PatientRecordEdit::SetContact(Contact::Guardian(Box::new(
                    note,
                ))))
                .unwrap(),
            _ => {}
        }

        r
    }

    #[test]
    fn field_delta_v1_round_trip_across_200_diverse_transitions() {
        for seed in 0..200u64 {
            let mut a = make_record(seed);
            let b = make_record(seed.wrapping_mul(31).wrapping_add(7));

            let delta = a.diff(&b).unwrap();
            let wire = delta.encode();
            let decoded = FieldDeltaV1::decode(&wire).unwrap();
            assert_eq!(
                delta, decoded,
                "PFD1 wire round-trip mismatch at seed {seed}"
            );

            a.apply_delta(&decoded).unwrap();
            assert_eq!(a, b, "a.apply_delta(a.diff(b)) mismatch at seed {seed}");
        }
    }

    #[test]
    fn apply_recording_matches_snapshot_diff_and_reproduces_target() {
        let mut origin = make_record(42);
        let mut consumer = origin.clone();

        let edits = vec![
            PatientRecordEdit::SetAge(77),
            PatientRecordEdit::UpsertMedDoses("budesonide".into(), 200),
            PatientRecordEdit::RemoveMedDoses("albuterol".into()),
            PatientRecordEdit::PushDiagnoses("J45.9".into()),
            PatientRecordEdit::SetContact(Contact::Phone("555-9999".into())),
            PatientRecordEdit::ClearMiddleName,
        ];

        for edit in edits {
            let before = origin.clone();
            let rec_delta = origin.apply_recording(edit).unwrap();
            let wire = rec_delta.encode();
            let decoded = FieldDeltaV1::decode(&wire).unwrap();
            consumer.apply_delta(&decoded).unwrap();
            assert_eq!(consumer, origin);

            // Also verify snapshot diff produces identical resulting state.
            let mut snap_consumer = before;
            let snap_delta = snap_consumer.diff(&origin).unwrap();
            snap_consumer.apply_delta(&snap_delta).unwrap();
            assert_eq!(snap_consumer, origin);
        }
    }

    #[test]
    fn recursive_projection_redacts_repeated_and_map_valued_messages() {
        // 1. Conformance PatientRecord: repeated `notes` (12) and map `events` (14) with PRIVATE tag.
        let mut rec = PatientRecord::default();
        let private_note = NestedNote {
            author: "dr-alice".into(),
            timestamp: 999,
            tag: Some("PRIVATE".into()),
            ..Default::default()
        };
        rec.notes.push(private_note.clone());
        rec.events.insert(10, private_note);

        let author_only = ProjectionMask::from_fields([1]); // NestedNote.author only
        let mask = ProjectionMask::new()
            .include_nested(12, author_only.clone())
            .include_nested(14, author_only);

        let proj = rec.project(&mask).unwrap();
        assert_eq!(proj.notes.len(), 1);
        assert_eq!(proj.notes[0].author, "dr-alice");
        assert_eq!(proj.notes[0].timestamp, 0);
        assert_eq!(
            proj.notes[0].tag, None,
            "repeated message leaked PRIVATE tag!"
        );

        assert_eq!(proj.events.len(), 1);
        assert_eq!(proj.events[&10].author, "dr-alice");
        assert_eq!(proj.events[&10].timestamp, 0);
        assert_eq!(
            proj.events[&10].tag, None,
            "map message leaked PRIVATE tag!"
        );
    }

    #[test]
    fn opensafely_nested_redaction_canary_and_independent_generic_parity() {
        let mut ehr = EhrPatientRecord {
            patient: buffa::MessageField::some(PatientHeader {
                mrn: "NHS-999".into(),
                version: 5,
                age_band: 2,
                region_id: 7,
                public_blob: b"ok".to_vec(),
                ..Default::default()
            }),
            confidential: buffa::MessageField::some(ConfidentialSection {
                canary: "TOP-SECRET-CANARY".into(),
                notes: b"DO-NOT-DISCLOSE".to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        };
        ehr.apply_recording(EhrPatientRecordEdit::UpsertMedications(
            "m1".into(),
            MedicationLine {
                dmd_code: "39113611000001102".into(),
                amount_cents: 1250,
                memo: b"SECRET-MED-MEMO".to_vec(),
                ..Default::default()
            },
        ))
        .unwrap();
        ehr.apply_recording(EhrPatientRecordEdit::UpsertClinicalEvents(
            "e1".into(),
            ClinicalEvent {
                snomed_code: "195967001".into(),
                value_scaled: 985,
                body: b"SECRET-CLINICAL-NOTE".to_vec(),
                ..Default::default()
            },
        ))
        .unwrap();

        // Disclose patient header + medication dmd_code/amount_cents (NO memo) + clinical snomed/value (NO body), NO confidential!
        let mask = ProjectionMask::new()
            .include(1)
            .include_nested(2, ProjectionMask::from_fields([1, 2]))
            .include_nested(3, ProjectionMask::from_fields([1, 2]));

        let proj = ehr.project(&mask).unwrap();
        assert!(proj.confidential.as_option().is_none());
        assert_eq!(proj.medications["m1"].dmd_code, "39113611000001102");
        assert!(
            proj.medications["m1"].memo.is_empty(),
            "MedicationLine.memo leaked!"
        );
        assert_eq!(proj.clinical_events["e1"].snomed_code, "195967001");
        assert!(
            proj.clinical_events["e1"].body.is_empty(),
            "ClinicalEvent.body leaked!"
        );

        let proj_wire = ProtoArcValue::encode(&proj).unwrap();
        assert!(!proj_wire.windows(6).any(|w| w == b"SECRET"));
        assert!(!proj_wire.windows(6).any(|w| w == b"CANARY"));

        // INDEPENDENT generic ProtoArc projection from the UNPROJECTED record!
        let pool = DescriptorPool::decode(FDS_BYTES).unwrap();
        let desc = pool
            .message_by_name("protoarc.opensafely.EhrPatientRecord")
            .unwrap();
        let full_wire = ProtoArcValue::encode(&ehr).unwrap();
        let full_arc = from_wire(&pool, desc, &full_wire, RedactionMode::None).unwrap();

        // Independently project the generic ProtoNode tree using `mask`.
        fn project_generic_node(
            node: &protoarc_tree::ProtoNode,
            mask: &ProjectionMask,
        ) -> protoarc_tree::ProtoNode {
            let mut fields = std::collections::BTreeMap::new();
            for (&fnum, fval) in node.fields() {
                if !mask.contains(fnum) {
                    continue;
                }
                let projected_val = if let Some(sub) = mask.sub_mask(fnum) {
                    match fval {
                        FieldValue::Message(protoarc_tree::NodeRef::Hot(child)) => {
                            FieldValue::Message(protoarc_tree::NodeRef::Hot(std::sync::Arc::new(
                                project_generic_node(child, sub),
                            )))
                        }
                        FieldValue::Map(entries) => {
                            let mut out_map = std::collections::BTreeMap::new();
                            for (k, v) in entries.iter() {
                                let pv = match v {
                                    FieldValue::Message(protoarc_tree::NodeRef::Hot(child)) => {
                                        FieldValue::Message(protoarc_tree::NodeRef::Hot(
                                            std::sync::Arc::new(project_generic_node(child, sub)),
                                        ))
                                    }
                                    other => other.clone(),
                                };
                                out_map.insert(k.clone(), pv);
                            }
                            FieldValue::map(out_map)
                        }
                        other => other.clone(),
                    }
                } else {
                    fval.clone()
                };
                fields.insert(fnum, projected_val);
            }
            protoarc_tree::ProtoNode::new(RedactionMode::None, fields, Vec::new())
        }

        let generic_proj_node = project_generic_node(full_arc.root(), &mask);
        let generic_proj_arc =
            protoarc_tree::ProtoArc::from_node(std::sync::Arc::new(generic_proj_node));
        let generic_wire =
            to_wire_with_scheme(&ExactScheme, &pool, desc, &generic_proj_arc).unwrap();
        let generic_decoded = EhrPatientRecord::decode_from_slice(&generic_wire).unwrap();

        assert_eq!(
            proj, generic_decoded,
            "CompiledFlat::project MUST match independent generic ProtoArc projection"
        );
    }

    #[test]
    fn failed_apply_delta_is_strictly_atomic_no_partial_mutation() {
        let mut rec = make_record(7);
        let original = rec.clone();

        // Delta with valid patient_id update (field 1) followed by malformed i32 age (field 2).
        let mut bad_delta = FieldDeltaV1::new();
        bad_delta.insert(1, FieldDeltaOp::SetBytes(b"CHANGED".to_vec()));
        bad_delta.insert(2, FieldDeltaOp::SetBytes(vec![1, 2])); // bad i32 len (needs 4B)

        let res = rec.apply_delta(&bad_delta);
        assert!(matches!(res, Err(FieldDeltaError::Decode { field: 2, .. })));
        assert_eq!(
            rec, original,
            "failed apply_delta MUST NOT partially mutate patient_id!"
        );
    }

    #[test]
    fn pfd1_strict_decoder_rejects_trailing_bytes_duplicates_and_bad_magic() {
        let mut d = FieldDeltaV1::new();
        d.insert(1, FieldDeltaOp::SetBytes(b"abc".to_vec()));
        let mut wire = d.encode().to_vec();

        // Trailing byte refused.
        wire.push(0x00);
        assert_eq!(
            FieldDeltaV1::decode(&wire),
            Err(FieldDeltaError::TrailingBytes)
        );

        // Duplicate field number refused: craft PFD1 v1 with 2 ops both on field 1.
        let dup_wire: &[u8] = &[
            b'P', b'F', b'D', b'1', 1, // header
            2, // op_count = 2
            1, 2, // field 1, OP_CLEAR
            1, 2, // field 1, OP_CLEAR (duplicate!)
        ];
        assert_eq!(
            FieldDeltaV1::decode(dup_wire),
            Err(FieldDeltaError::DuplicateField(1))
        );

        // Bad magic refused.
        assert_eq!(
            FieldDeltaV1::decode(b"XXXX\x01\x00"),
            Err(FieldDeltaError::BadMagic)
        );
    }

    #[test]
    fn unknown_fields_preserved_across_diff_and_apply_delta() {
        let mut a = make_record(1);
        let mut b = a.clone();

        let mut uf = buffa::UnknownFields::new();
        uf.push(buffa::UnknownField {
            number: 999,
            data: buffa::UnknownFieldData::Varint(12345),
        });
        b.apply(PatientRecordEdit::SetUnknownFields(uf)).unwrap();

        let delta = a.diff(&b).unwrap();
        assert!(delta.ops.contains_key(&0));
        let decoded = FieldDeltaV1::decode(&delta.encode()).unwrap();
        a.apply_delta(&decoded).unwrap();
        assert_eq!(
            ProtoArcValue::encode(&a).unwrap(),
            ProtoArcValue::encode(&b).unwrap()
        );
    }

    #[test]
    fn incremental_disclosure_homomorphism_and_zero_canary_leakage() {
        use crate::protoarc_compiled_merkle::EhrPatientRecordMerkle;
        use crate::protoarc_compiled_persistent::EhrPatientRecordPersistent;

        let med_mask = ProjectionMask::new()
            .include(1) // patient header
            .include_nested(2, ProjectionMask::from_fields([1, 2])); // medications: dmd_code + amount_cents (NO memo!)

        let mut origin_flat = EhrPatientRecord::default();
        let mut origin_pers = EhrPatientRecordPersistent::default();
        let mut origin_merk = EhrPatientRecordMerkle::default();

        let mut consumer_flat = origin_flat.project(&med_mask).unwrap();
        let mut consumer_pers = origin_pers.project(&med_mask).unwrap();
        let mut consumer_merk = origin_merk.project(&med_mask).unwrap();

        // 1. Restricted-only edit (ConfidentialSection) MUST produce an EMPTY disclosed delta!
        let conf_edit = EhrPatientRecordEdit::SetConfidential(ConfidentialSection {
            canary: "TOP-SECRET-CANARY".into(),
            notes: b"RESTRICTED".to_vec(),
            ..Default::default()
        });
        let raw_d = origin_flat.apply_recording(conf_edit.clone()).unwrap();
        let disp_d = origin_flat.project_delta(&raw_d, &med_mask).unwrap();
        assert!(
            disp_d.is_empty(),
            "restricted-only edit MUST produce empty disclosed delta"
        );
        origin_pers.apply(conf_edit.clone()).unwrap();
        origin_merk.apply(conf_edit).unwrap();

        // 2. 100 diverse edits: verify P(S ⊕ Δ) == P(S) ⊕ Δ_P at EVERY step across all 3 tiers!
        for i in 0..100u64 {
            let edit = match i % 3 {
                0 => EhrPatientRecordEdit::UpsertMedications(
                    format!("m_{}", i % 10),
                    MedicationLine {
                        dmd_code: format!("dmd-{i}"),
                        amount_cents: (i * 100) as i64,
                        memo: b"SECRET-MEMO-CANARY".to_vec(),
                        ..Default::default()
                    },
                ),
                1 => EhrPatientRecordEdit::UpsertClinicalEvents(
                    format!("e_{}", i % 10),
                    ClinicalEvent {
                        snomed_code: format!("snomed-{i}"),
                        value_scaled: 980,
                        body: b"SECRET-BODY".to_vec(),
                        ..Default::default()
                    },
                ),
                _ => EhrPatientRecordEdit::RemoveMedications(format!("m_{}", (i + 3) % 10)),
            };

            let d_flat = origin_flat.apply_recording(edit.clone()).unwrap();
            let d_pers = origin_pers.apply_recording(edit.clone()).unwrap();
            let d_merk = origin_merk.apply_recording(edit).unwrap();
            assert_eq!(d_flat, d_pers);
            assert_eq!(d_flat, d_merk);

            let p_flat = origin_flat.project_delta(&d_flat, &med_mask).unwrap();
            let p_pers = origin_pers.project_delta(&d_pers, &med_mask).unwrap();
            let p_merk = origin_merk.project_delta(&d_merk, &med_mask).unwrap();
            assert_eq!(p_flat, p_pers);
            assert_eq!(p_flat, p_merk);

            // Disclosed delta wire bytes MUST NEVER contain SECRET or CANARY!
            let wire = p_flat.encode();
            assert!(!wire.windows(6).any(|w| w == b"SECRET"));
            assert!(!wire.windows(6).any(|w| w == b"CANARY"));

            // Apply disclosed delta to consumer: P(S) ⊕ Δ_P MUST equal P(S ⊕ Δ)!
            let dec = FieldDeltaV1::decode(&wire).unwrap();
            consumer_flat.apply_delta(&dec).unwrap();
            consumer_pers.apply_delta(&dec).unwrap();
            consumer_merk.apply_delta(&dec).unwrap();

            assert_eq!(consumer_flat, origin_flat.project(&med_mask).unwrap());
            assert_eq!(consumer_pers, origin_pers.project(&med_mask).unwrap());
            assert_eq!(consumer_merk, origin_merk.project(&med_mask).unwrap());
            assert_eq!(consumer_pers.to_flat(), consumer_flat);
            assert_eq!(consumer_merk.to_flat(), consumer_flat);
        }
    }

    #[test]
    fn compiled_merkle_bit_identical_root_and_interoperable_parc3_witnesses() {
        use crate::protoarc_compiled_merkle::EhrPatientRecordMerkle;
        use crate::protoarc_compiled_persistent::EhrPatientRecordPersistent;
        use protoarc_tree::{CommittedProtoArc, MemStore, verify_proof};

        let mut ehr_p = EhrPatientRecordPersistent::default();
        ehr_p
            .apply(EhrPatientRecordEdit::SetPatient(PatientHeader {
                mrn: "NHS-777".into(),
                version: 3,
                age_band: 2,
                region_id: 4,
                public_blob: b"pub".to_vec(),
                ..Default::default()
            }))
            .unwrap();
        ehr_p
            .apply(EhrPatientRecordEdit::UpsertMedications(
                "m1".into(),
                MedicationLine {
                    dmd_code: "39113611000001102".into(),
                    amount_cents: 1500,
                    memo: b"private-memo".to_vec(),
                    ..Default::default()
                },
            ))
            .unwrap();

        // Verify O(1) persistent fork isolation (mutating fork does not touch retained cut).
        let retained_cut = ehr_p.clone();
        let mut forked = ehr_p.clone();
        forked
            .apply(EhrPatientRecordEdit::UpsertMedications(
                "m2".into(),
                MedicationLine {
                    dmd_code: "999".into(),
                    amount_cents: 500,
                    memo: vec![],
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(retained_cut.medications.len(), 1);
        assert_eq!(forked.medications.len(), 2);

        // Now wrap `forked` in CompiledMerkle and compare against generic interpreted PARC3!
        let m = EhrPatientRecordMerkle::from_persistent(forked);
        let compiled_root = m.root().unwrap();

        let store = MemStore::new();
        let dehydrated_root = m.dehydrate(&store).unwrap();
        assert_eq!(compiled_root, dehydrated_root);

        // Independently decode canonical wire bytes via generic protoarc-wire!
        let pool = DescriptorPool::decode(FDS_BYTES).unwrap();
        let desc = pool
            .message_by_name("protoarc.opensafely.EhrPatientRecord")
            .unwrap();
        let wire = m.encode().unwrap();
        let generic_arc = from_wire(&pool, desc, &wire, RedactionMode::None).unwrap();
        let generic_root = generic_arc
            .root_hash(&protoarc_tree::Sha256Alg::default())
            .unwrap();

        // CRITICAL INVARIANT: bit-identical TreeHash roots!
        assert_eq!(
            compiled_root, generic_root,
            "CompiledMerkle root MUST be bit-identical to generic interpreted PARC3"
        );

        // CRITICAL INVARIANT: FieldProof witnesses from CompiledMerkle verify against generic_root!
        let mask = ProjectionMask::from_fields([1, 2]);
        let proofs = m.prove(&mask).unwrap();
        assert_eq!(proofs.len(), 2);
        for proof in &proofs {
            assert!(
                verify_proof(generic_root, proof, RedactionMode::None),
                "CompiledMerkle FieldProof MUST verify against generic PARC3 root"
            );
        }
    }

    #[test]
    fn parc3_v2_radix16_bit_identical_proofs_and_warm_dehydration() {
        use crate::protoarc_compiled_merkle::EhrPatientRecordMerkle;
        use crate::protoarc_compiled_persistent::EhrPatientRecordPersistent;
        use protoarc_tree::{
            CommittedProtoArc, CountingBlockStore, Dehydrator, MAP_COLLECTION_THRESHOLD, MapScheme,
            MemStore, ProtoArc, verify_proof,
        };

        let mut flat = EhrPatientRecord {
            patient: buffa::MessageField::some(PatientHeader {
                mrn: "NHS-V2-64".into(),
                version: 1,
                age_band: 3,
                region_id: 7,
                public_blob: vec![0xaa; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        for i in 0..64 {
            flat.medications.insert(
                format!("m_{i:04}"),
                MedicationLine {
                    dmd_code: format!("39113611{i:09}"),
                    amount_cents: (i as i64) * 100,
                    memo: b"PRIVATE".to_vec(),
                    ..Default::default()
                },
            );
        }

        let mut m =
            EhrPatientRecordMerkle::from_persistent(EhrPatientRecordPersistent::from_flat(&flat));
        let store = CountingBlockStore::new(MemStore::new());
        let mut session = Dehydrator::new(&store);
        let r0 = m.dehydrate_session(&mut session).unwrap();

        // Unchanged re-dehydration via borrowed Dehydrator MUST do 0 writes and 0 store lookups.
        let c_unchanged_before = store.counters();
        assert_eq!(m.dehydrate_session(&mut session).unwrap(), r0);
        let c_unchanged_after = store.counters();
        assert_eq!(c_unchanged_after.puts - c_unchanged_before.puts, 0);
        assert_eq!(c_unchanged_after.contains - c_unchanged_before.contains, 0);

        // Apply 1 single-key edit and dehydrate incrementally via borrowed Dehydrator.
        m.apply(EhrPatientRecordEdit::UpsertMedications(
            "m_0017".into(),
            MedicationLine {
                dmd_code: "39113611000009999".into(),
                amount_cents: 9999,
                memo: b"PRIVATE-UPDATED".to_vec(),
                ..Default::default()
            },
        ))
        .unwrap();
        let c_inc_before = store.counters();
        let r1 = m.dehydrate_session(&mut session).unwrap();
        let c_inc_after = store.counters();
        assert_ne!(r0, r1);
        let inc_puts = c_inc_after.puts - c_inc_before.puts;
        let inc_lookups = c_inc_after.contains - c_inc_before.contains;
        assert!(
            inc_puts <= 8,
            "expected O(log_16 K) block writes for K=64, got {inc_puts}"
        );
        assert!(
            inc_lookups <= 10,
            "expected O(log_16 K) store lookups for K=64, got {inc_lookups}"
        );

        // Bit-identical root vs generic interpreted PARC3 v2 (Radix16V1).
        let pool = DescriptorPool::decode(FDS_BYTES).unwrap();
        let desc = pool
            .message_by_name("protoarc.opensafely.EhrPatientRecord")
            .unwrap();
        let wire = m.encode().unwrap();
        let generic_v1 = from_wire(&pool, desc, &wire, RedactionMode::None).unwrap();
        let scheme = MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        };
        let generic_v2 = ProtoArc::from_node(std::sync::Arc::new(
            generic_v1.root().with_map_scheme(scheme).unwrap(),
        ));
        let generic_root = generic_v2
            .root_hash(&protoarc_tree::Sha256Alg::default())
            .unwrap();
        assert_eq!(
            r1, generic_root,
            "CompiledMerkle PARC3 v2 root MUST be bit-identical to generic PARC3 v2"
        );

        // Interoperable PARC3 v2 FieldProof verification (exercises ProofValue::MapCollection).
        let proofs = m.prove(&ProjectionMask::from_fields([1])).unwrap();
        assert_eq!(proofs.len(), 1);
        assert!(verify_proof(generic_root, &proofs[0], RedactionMode::None));
    }
}
