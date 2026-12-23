// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 4: Block Integrity & Protobuf Compatibility Gate (Astra #5 — 13-Check Matrix).
//!
//! Runs continuously inside the harness to verify:
//! - 9 Protobuf wire & semantic checks: unknown-field preservation, explicit presence vs. default,
//!   ordered repeated round-trip, wire vs. canonical semantic equality, selective disclosure
//!   invariance, oneof replacement & clearing (plus wire eviction), map key canonical ordering &
//!   duplicate-key last-value-wins, v2->v1->v2 schema evolution preservation, and `buffa`
//!   differential round-trip across raw, schema-guided, and typed persistent `EhrPatientRecord`.
//! - 4 storage-engine cryptographic block tamper checks (`VerifyMode::OnRead` +
//!   `VerifyMode::FullScan`) across `RedbProvider`, `SqliteProvider`, `FjallProvider`, and
//!   `ProtectedSlabProvider`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use protoarc::provider::{
    PublishedManifest, StorageProvider, SyncMode, VerifyMode, WriteTransaction,
};
use protoarc::{
    ArcError, ExactScheme, FieldDiff, FieldEdit, FieldKind, FieldKindTable, FieldPath, FieldValue,
    MapKey, Mask, MmapProtectedSlabOptions, ProtectedSlabProvider, ProtoArc, ProtoNode,
    RedactionMode, Scalar, ScalarKind, Sha256Alg, SlabBacking, TreeHash, ValueKind,
    dehydrate_into_tx, from_wire, from_wire_raw, to_wire_raw, to_wire_with_scheme,
};
use protoarc_codegen_conformance::CONFORMANCE_FDS_BYTES;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_codegen_conformance::protoarc_compiled_persistent::EhrPatientRecordPersistent;
use protoarc_store_fjall::FjallProvider;
use protoarc_store_redb::RedbProvider;
use protoarc_store_sqlite::SqliteProvider;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct CompatReport {
    pub track: &'static str,
    pub unknown_fields_preserved: bool,
    pub explicit_presence_vs_default: bool,
    pub repeated_order_edit_roundtrip: bool,
    pub wire_vs_semantic_equality: bool,
    pub selective_disclosure_invariance: bool,
    pub oneof_replacement_and_clearing: bool,
    pub map_ordering_and_duplicate_keys: bool,
    pub schema_evolution_roundtrip: bool,
    pub buffa_differential_roundtrip: bool,
    pub redb_tamper_detected: bool,
    pub sqlite_tamper_detected: bool,
    pub fjall_tamper_detected: bool,
    pub protected_slab_tamper_detected: bool,
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            break;
        }
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
}

fn push_len_delimited(out: &mut Vec<u8>, field_num: u32, payload: &[u8]) {
    push_varint(out, ((field_num as u64) << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn push_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
    push_varint(out, (field_num as u64) << 3);
    push_varint(out, val);
}

fn encode_str_i64_map_entry(field_num: u32, key: &str, val: u64) -> Vec<u8> {
    let mut entry = Vec::new();
    push_len_delimited(&mut entry, 1, key.as_bytes());
    push_varint_field(&mut entry, 2, val);
    let mut out = Vec::new();
    push_len_delimited(&mut out, field_num, &entry);
    out
}

fn check_tamper<P: StorageProvider>(
    provider: &P,
    corrupt: impl FnOnce(TreeHash, &[u8]),
    arc: &ProtoArc,
    alg: &Sha256Alg,
) -> bool {
    let s0 = provider.snapshot().unwrap();
    let mut tx = provider.begin_write().unwrap();
    let root = dehydrate_into_tx(arc, alg, &s0, &mut tx).unwrap();
    tx.publish_manifest(
        "t",
        &PublishedManifest::new(1, "t/1", vec![root], b"".as_slice()),
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    let mut bad = protoarc::BlockReader::get(&provider.snapshot().unwrap(), &root)
        .unwrap()
        .unwrap()
        .to_vec();
    *bad.last_mut().unwrap() ^= 0xFF;
    corrupt(root, &bad);

    provider.verify(VerifyMode::FullScan).is_err()
        && protoarc::BlockReader::get(&provider.snapshot().unwrap(), &root).is_err()
}

pub fn run(base_dir: &Path) -> CompatReport {
    println!("--- Track 4: Protobuf Semantics & 4-Engine Block Integrity Gate (13 checks) ---");
    let alg = Sha256Alg::default();
    let pool = DescriptorPool::decode(CONFORMANCE_FDS_BYTES).expect("decode conformance fds");
    let patient_desc = pool
        .message_by_name("protoarc.v04.conformance.PatientRecord")
        .expect("PatientRecord descriptor");
    let ehr_desc = pool
        .message_by_name("protoarc.opensafely.EhrPatientRecord")
        .expect("EhrPatientRecord descriptor");

    // 1. Unknown-field preservation across raw wire decode -> re-encode (field 1 = 42, unknown field 99 = 127).
    let wire_u = vec![0x08, 42, 0x98, 0x06, 0x7F];
    let arc_u = from_wire_raw(&wire_u, RedactionMode::None).unwrap();
    let wire_u2 = to_wire_raw(&arc_u).unwrap();
    let unknown_fields_preserved = wire_u == wire_u2 && !wire_u.is_empty();

    // 2. Explicit presence (field set to 0) vs absent field produce distinct roots.
    let mut present_zero = BTreeMap::new();
    present_zero.insert(1, FieldValue::Scalar(Scalar::Uint64(0)));
    let r_present = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        present_zero,
        Vec::new(),
    )))
    .root_hash(&alg)
    .unwrap();
    let r_absent = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::new(),
        Vec::new(),
    )))
    .root_hash(&alg)
    .unwrap();
    let explicit_presence_vs_default = r_present != r_absent;

    // 3. Ordered repeated field preservation across raw wire round-trip (field 2 = [10, 20, 30]).
    let wire_rep = vec![0x10, 10, 0x10, 20, 0x10, 30];
    let dec_rep = from_wire_raw(&wire_rep, RedactionMode::None).unwrap();
    let repeated_order_edit_roundtrip = to_wire_raw(&dec_rep).unwrap() == wire_rep;

    // 4. Wire order vs canonical semantic root equality:
    //    - Schema-less unknown fields preserve exact wire arrival order (`r_raw_ab != r_raw_ba`).
    //    - Schema-known fields canonicalize by ascending field number (`r_known_ab == r_known_ba`).
    let wire_ab = vec![0x08, 0x01, 0x10, 0x02];
    let wire_ba = vec![0x10, 0x02, 0x08, 0x01];
    let r_raw_ab = from_wire_raw(&wire_ab, RedactionMode::None)
        .unwrap()
        .root_hash(&alg)
        .unwrap();
    let r_raw_ba = from_wire_raw(&wire_ba, RedactionMode::None)
        .unwrap()
        .root_hash(&alg)
        .unwrap();
    let mut k_ab = BTreeMap::new();
    k_ab.insert(1, FieldValue::Scalar(Scalar::Uint64(1)));
    k_ab.insert(2, FieldValue::Scalar(Scalar::Uint64(2)));
    let mut k_ba = BTreeMap::new();
    k_ba.insert(2, FieldValue::Scalar(Scalar::Uint64(2)));
    k_ba.insert(1, FieldValue::Scalar(Scalar::Uint64(1)));
    let r_known_ab = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        k_ab,
        Vec::new(),
    )))
    .root_hash(&alg)
    .unwrap();
    let r_known_ba = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        k_ba,
        Vec::new(),
    )))
    .root_hash(&alg)
    .unwrap();
    let wire_vs_semantic_equality = r_raw_ab != r_raw_ba && r_known_ab == r_known_ba;

    // 5. Selective disclosure invariance (changing hidden field under `None` redaction leaves projected root identical).
    let make_msg = |secret: u64| {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::Scalar(Scalar::Uint64(7))); // public
        f.insert(2, FieldValue::Scalar(Scalar::Uint64(secret))); // private
        ProtoArc::from_node(Arc::new(ProtoNode::new(RedactionMode::None, f, Vec::new())))
    };
    let mut kinds = FieldKindTable::new();
    let root_id = kinds.root();
    kinds
        .field(
            root_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap()
        .field(
            root_id,
            2,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap();
    let mask = Mask::selecting(vec![FieldPath::fields(&[1])]);
    let p1 = make_msg(111).apply(&mask, &kinds).unwrap();
    let p2 = make_msg(999).apply(&mask, &kinds).unwrap();
    let selective_disclosure_invariance =
        p1.arc().root_hash(&alg).unwrap() == p2.arc().root_hash(&alg).unwrap();

    // 6. Oneof replacement, clearing, and wire eviction (`FieldKind::Oneof` + `ProtoArc::fork` + `from_wire`).
    let mut oneof_kinds = FieldKindTable::new();
    let o_root = oneof_kinds.root();
    oneof_kinds
        .field(
            o_root,
            17,
            FieldKind::Oneof {
                group: 0,
                value: ValueKind::String,
            },
        )
        .unwrap()
        .field(
            o_root,
            18,
            FieldKind::Oneof {
                group: 0,
                value: ValueKind::String,
            },
        )
        .unwrap();
    let mask_oneof = Mask::selecting(vec![FieldPath::fields(&[17]), FieldPath::fields(&[18])]);
    let mut f_a = BTreeMap::new();
    f_a.insert(17, FieldValue::String(Arc::from("alice@example.org")));
    let arc_a = ProtoArc::from_node(Arc::new(ProtoNode::new(RedactionMode::None, f_a, vec![])));
    // Simultaneously populating both members of the same oneof group is refused by `FieldKindTable`.
    let conflict_arc = arc_a
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[18]),
            FieldValue::String(Arc::from("555-0100")),
        )]))
        .unwrap();
    let conflict_refused = matches!(
        conflict_arc.apply(&mask_oneof, &oneof_kinds),
        Err(ArcError::OneofConflict {
            first: 17,
            second: 18
        })
    );
    // Replacing member A (17) with member B (18) leaves only B set and passes oneof validation.
    let arc_b = arc_a
        .fork(&FieldDiff::new(vec![
            FieldEdit::remove(FieldPath::fields(&[17])),
            FieldEdit::set(
                FieldPath::fields(&[18]),
                FieldValue::String(Arc::from("555-0100")),
            ),
        ]))
        .unwrap();
    let replaced_ok = arc_b.apply(&mask_oneof, &oneof_kinds).is_ok()
        && arc_b.root().get_field(17).is_none()
        && arc_b.root().get_field(18) == Some(&FieldValue::String(Arc::from("555-0100")));
    // Removing member B leaves the oneof completely unset.
    let arc_cleared = arc_b
        .fork(&FieldDiff::new(vec![FieldEdit::remove(FieldPath::fields(
            &[18],
        ))]))
        .unwrap();
    let cleared_ok = arc_cleared.apply(&mask_oneof, &oneof_kinds).is_ok()
        && arc_cleared.root().get_field(17).is_none()
        && arc_cleared.root().get_field(18).is_none();
    // Schema-guided wire decode with member A followed by member B evicts member A.
    let mut oneof_wire = Vec::new();
    push_len_delimited(&mut oneof_wire, 17, b"alice@example.org");
    push_len_delimited(&mut oneof_wire, 18, b"555-0100");
    let wire_oneof_arc = from_wire(&pool, patient_desc, &oneof_wire, RedactionMode::None).unwrap();
    let wire_eviction_ok = wire_oneof_arc.root().get_field(17).is_none()
        && wire_oneof_arc.root().get_field(18) == Some(&FieldValue::String(Arc::from("555-0100")));
    let oneof_replacement_and_clearing =
        conflict_refused && replaced_ok && cleared_ok && wire_eviction_ok;

    // 7. Map canonical ordering & duplicate-key last-value-wins semantics (`PatientRecord.med_doses` = field 13).
    let mut map_ab = encode_str_i64_map_entry(13, "alpha", 10);
    map_ab.extend_from_slice(&encode_str_i64_map_entry(13, "beta", 20));
    let mut map_ba = encode_str_i64_map_entry(13, "beta", 20);
    map_ba.extend_from_slice(&encode_str_i64_map_entry(13, "alpha", 10));
    let r_map_ab = from_wire(&pool, patient_desc, &map_ab, RedactionMode::None)
        .unwrap()
        .root_hash(&alg)
        .unwrap();
    let r_map_ba = from_wire(&pool, patient_desc, &map_ba, RedactionMode::None)
        .unwrap()
        .root_hash(&alg)
        .unwrap();
    let mut map_dup = encode_str_i64_map_entry(13, "alpha", 10);
    map_dup.extend_from_slice(&encode_str_i64_map_entry(13, "alpha", 99));
    let arc_dup = from_wire(&pool, patient_desc, &map_dup, RedactionMode::None).unwrap();
    let map_single = encode_str_i64_map_entry(13, "alpha", 99);
    let arc_single = from_wire(&pool, patient_desc, &map_single, RedactionMode::None).unwrap();
    let dup_last_wins = matches!(
        arc_dup.root().get_field(13),
        Some(FieldValue::Map(m))
            if m.len() == 1
                && m.get(&MapKey::String("alpha".into()))
                    == Some(&FieldValue::Scalar(Scalar::Int64(99)))
    ) && arc_dup.root_hash(&alg).unwrap()
        == arc_single.root_hash(&alg).unwrap();
    let map_ordering_and_duplicate_keys = r_map_ab == r_map_ba && dup_last_wins;

    // 8. Forward/backward schema evolution: v2 message with added fields (77, 78) decoded by v1
    //    preserves unknown fields and re-encodes back to v2 without data loss.
    let mut v2_wire = Vec::new();
    push_len_delimited(&mut v2_wire, 1, b"pat-v2-001");
    push_varint_field(&mut v2_wire, 2, 42);
    push_len_delimited(&mut v2_wire, 77, b"v2-extension-payload");
    push_varint_field(&mut v2_wire, 78, 12345);
    let v1_decoded = from_wire(&pool, patient_desc, &v2_wire, RedactionMode::None).unwrap();
    let v1_reencoded = to_wire_with_scheme(&ExactScheme, &pool, patient_desc, &v1_decoded).unwrap();
    let v2_roundtrip_raw = from_wire_raw(&v1_reencoded, RedactionMode::None).unwrap();
    let v2_raw_exact =
        to_wire_raw(&from_wire_raw(&v2_wire, RedactionMode::None).unwrap()).unwrap() == v2_wire;
    let unknown_77_preserved = v1_decoded
        .root()
        .unknown()
        .iter()
        .any(|u| u.field_number == 77 && u.raw_bytes == b"v2-extension-payload")
        && v2_roundtrip_raw
            .root()
            .unknown()
            .iter()
            .any(|u| u.field_number == 77 && u.raw_bytes == b"v2-extension-payload");
    let unknown_78_preserved = v1_decoded
        .root()
        .unknown()
        .iter()
        .any(|u| u.field_number == 78)
        && v2_roundtrip_raw
            .root()
            .unknown()
            .iter()
            .any(|u| u.field_number == 78);
    let schema_evolution_roundtrip = v2_raw_exact
        && v1_decoded.root().get_field(1) == Some(&FieldValue::String(Arc::from("pat-v2-001")))
        && v1_decoded.root().get_field(2) == Some(&FieldValue::Scalar(Scalar::Int32(42)))
        && unknown_77_preserved
        && unknown_78_preserved;

    // 9. Differential `buffa` round-trip on rich `EhrPatientRecord` (raw wire, schema-guided wire,
    //    and typed `EhrPatientRecordPersistent::from_flat` -> `to_flat`).
    let mut ehr = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: "NHS-424242".into(),
            version: 9,
            age_band: 4,
            region_id: 12,
            public_blob: b"cohort-a-public-meta".to_vec(),
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "CANARY-9911".into(),
            notes: b"restricted-clinical-notes".to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    ehr.medications.insert(
        "rx-001".into(),
        MedicationLine {
            dmd_code: "39113611000001102".into(),
            amount_cents: 1450,
            memo: b"inhaler-refill-q1".to_vec(),
            issued_on: "2026-03-14".into(),
            ..Default::default()
        },
    );
    ehr.medications.insert(
        "rx-002".into(),
        MedicationLine {
            dmd_code: "322236009".into(),
            amount_cents: 890,
            memo: b"paracetamol-500mg".to_vec(),
            issued_on: "2026-04-02".into(),
            ..Default::default()
        },
    );
    let ehr_wire = ehr.encode_to_vec();
    let ehr_raw_wire =
        to_wire_raw(&from_wire_raw(&ehr_wire, RedactionMode::None).unwrap()).unwrap();
    let ehr_from_raw = EhrPatientRecord::decode_from_slice(&ehr_raw_wire).unwrap();
    let ehr_schema_arc = from_wire(&pool, ehr_desc, &ehr_wire, RedactionMode::None).unwrap();
    let ehr_schema_wire =
        to_wire_with_scheme(&ExactScheme, &pool, ehr_desc, &ehr_schema_arc).unwrap();
    let ehr_from_schema = EhrPatientRecord::decode_from_slice(&ehr_schema_wire).unwrap();
    let ehr_from_persistent = EhrPatientRecordPersistent::from_flat(&ehr).to_flat();
    let ehr_pers_wire = ehr_from_persistent.encode_to_vec();
    let ehr_pers_decoded = EhrPatientRecord::decode_from_slice(&ehr_pers_wire).unwrap();
    let buffa_differential_roundtrip = ehr_from_raw == ehr
        && ehr_from_schema == ehr
        && ehr_from_persistent == ehr
        && ehr_pers_decoded == ehr;

    // 10-13. Block bitrot / tamper detection across all 4 storage engines using one generic helper.
    let redb_tamper_detected = {
        let p = RedbProvider::open_with(base_dir.join("redb"), VerifyMode::OnRead).unwrap();
        check_tamper(
            &p,
            |root, bad| p.corrupt_block_for_test(root, bad).unwrap(),
            &arc_u,
            &alg,
        )
    };
    let sqlite_tamper_detected = {
        let p = SqliteProvider::open_with(base_dir.join("sqlite"), VerifyMode::OnRead).unwrap();
        check_tamper(
            &p,
            |root, bad| p.corrupt_block_for_test(root, bad).unwrap(),
            &arc_u,
            &alg,
        )
    };
    let fjall_tamper_detected = {
        let p = FjallProvider::open_with(base_dir.join("fjall"), VerifyMode::OnRead).unwrap();
        check_tamper(
            &p,
            |root, bad| p.corrupt_block_for_test(root, bad).unwrap(),
            &arc_u,
            &alg,
        )
    };
    let protected_slab_tamper_detected = {
        let slab_dir = base_dir.join("protected-slab");
        let p = ProtectedSlabProvider::open_with(
            &slab_dir,
            MmapProtectedSlabOptions {
                small_slab_capacity: 64 * 1024,
                backing: SlabBacking::File,
            },
            VerifyMode::OnRead,
        )
        .unwrap();
        check_tamper(
            &p,
            |root, _bad| {
                // Seal WAL-resident small chunks into a physical `.bin` slab, then flip its last byte on disk.
                p.sync().expect("seal active slab");
                let loc = p
                    .protected_slab()
                    .location(&root)
                    .expect("slab location")
                    .expect("block sealed in slab");
                let bin_path = slab_dir
                    .join("slabs")
                    .join(format!("{:016x}.bin", loc.slab_id));
                fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644)).unwrap();
                let mut bytes = fs::read(&bin_path).unwrap();
                let idx = loc.offset + loc.len - 1;
                bytes[idx] ^= 0xFF;
                let mut f = fs::OpenOptions::new().write(true).open(&bin_path).unwrap();
                f.seek(SeekFrom::Start(idx as u64)).unwrap();
                f.write_all(&[bytes[idx]]).unwrap();
                f.sync_all().unwrap();
                drop(f);
                fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o444)).unwrap();
            },
            &arc_u,
            &alg,
        )
    };

    let report = CompatReport {
        track: "compat",
        unknown_fields_preserved,
        explicit_presence_vs_default,
        repeated_order_edit_roundtrip,
        wire_vs_semantic_equality,
        selective_disclosure_invariance,
        oneof_replacement_and_clearing,
        map_ordering_and_duplicate_keys,
        schema_evolution_roundtrip,
        buffa_differential_roundtrip,
        redb_tamper_detected,
        sqlite_tamper_detected,
        fjall_tamper_detected,
        protected_slab_tamper_detected,
    };

    assert!(report.unknown_fields_preserved);
    assert!(report.explicit_presence_vs_default);
    assert!(report.repeated_order_edit_roundtrip);
    assert!(report.wire_vs_semantic_equality);
    assert!(report.selective_disclosure_invariance);
    assert!(report.oneof_replacement_and_clearing);
    assert!(report.map_ordering_and_duplicate_keys);
    assert!(report.schema_evolution_roundtrip);
    assert!(report.buffa_differential_roundtrip);
    assert!(report.redb_tamper_detected);
    assert!(report.sqlite_tamper_detected);
    assert!(report.fjall_tamper_detected);
    assert!(report.protected_slab_tamper_detected);

    println!("  [PASS] All 13 Protobuf semantics & 4-engine block tamper checks passed.\n");
    report
}
