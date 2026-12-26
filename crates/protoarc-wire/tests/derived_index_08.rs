// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 `protoarc-wire` tests for `proto/protoarc/derived_index.proto` (`50403`):
//! - End-to-end compilation of an `edition = "2023"` `.proto` schema using `protoc_bin_vendored`
//!   with `[(protoarc.derived_index) = ...]` alongside `protoarc/path.proto` (`50401`) and
//!   `protoarc/mask_algebra.proto` (`50402`)
//! - Extraction of `DeclaredDerivedIndexSpec`s via `extract_derived_index_specs`
//! - Runtime maintenance and `#![no_std]` proof verification over a wire-decoded `ProtoArc`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_tree::{
    CommittedDerivedIndex, DeclaredDerivedIndexKind, FieldPath, MapKey, NodeRef, ProtoNode,
    RedactionMode, Scalar, provisional_chunk_config, verify_cut_indexed_absence,
    verify_cut_indexed_inclusion, verify_cut_windowed_washout,
};
use protoarc_wire::{
    DERIVED_INDEX_FIELD_OPTION_TAG, ExactScheme, extract_derived_index_specs, from_wire,
    to_wire_with_scheme,
};

#[test]
fn protoc_edition2023_derived_index_50403_extraction_and_wire_roundtrip() {
    assert_eq!(DERIVED_INDEX_FIELD_OPTION_TAG, 50_403);

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let local_proto = manifest_dir.join("proto");
    let repo_proto_dir = if local_proto.join("protoarc/derived_index.proto").exists() {
        local_proto
    } else {
        manifest_dir.join("../../proto")
    };
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include");

    let tmp_dir = std::env::temp_dir().join(format!(
        "protoarc_derived_index_08_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create temp dir");

    let schema_path = tmp_dir.join("clinical_cut_08.proto");
    fs::write(
        &schema_path,
        r#"edition = "2023";
package protoarc.test.cut08;

import "protoarc/path.proto";
import "protoarc/derived_index.proto";

message MedicationOrder {
  string dmd_code = 1;
  uint64 start_day = 2;
  uint64 end_day = 3;
}

message ClinicalEvent {
  uint64 snomed_code = 1;
  uint64 event_day = 2;
}

message PatientCutRecord {
  string patient_id = 1 [(protoarc.sieve) = { use_classes: ["demographics"] }];
  map<string, MedicationOrder> medications = 2 [
    (protoarc.sieve) = { use_classes: ["clinical"] },
    (protoarc.derived_index) = {
      index_name: "meds_washout_by_dmd"
      kind: WINDOWED_INTERVAL_SET
      key_field_number: 1
      start_ordinal_field_number: 2
      end_ordinal_field_number: 3
      source_plane: "clinical"
    }
  ];
  repeated ClinicalEvent events = 3 [
    (protoarc.sieve) = { use_classes: ["clinical"] },
    (protoarc.derived_index) = {
      index_name: "events_count_by_snomed"
      kind: CUMULATIVE_COUNT
      key_field_number: 1
      source_plane: "clinical"
    }
  ];
}
"#,
    )
    .expect("write test proto");

    let fds_path = tmp_dir.join("clinical_cut_08.fds");
    let out = Command::new(&protoc)
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", tmp_dir.display()))
        .arg(format!("--proto_path={}", repo_proto_dir.display()))
        .arg(format!("--proto_path={}", vendored_inc.display()))
        .arg("clinical_cut_08.proto")
        .output()
        .expect("run protoc");
    assert!(
        out.status.success(),
        "protoc failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let fds_bytes = fs::read(&fds_path).expect("read fds");
    let _ = fs::remove_dir_all(&tmp_dir);

    let fds = FileDescriptorSet::decode_from_slice(&fds_bytes).expect("decode FileDescriptorSet");
    let specs = extract_derived_index_specs(&fds, "protoarc.test.cut08.PatientCutRecord");
    assert_eq!(specs.len(), 2);

    assert_eq!(specs[0].index_name, "events_count_by_snomed");
    assert_eq!(specs[0].collection_path, FieldPath::fields(&[3]));
    assert_eq!(specs[0].kind, DeclaredDerivedIndexKind::CumulativeCount);
    assert_eq!(specs[0].key_field_number, 1);
    assert_eq!(specs[0].source_plane.as_deref(), Some("clinical"));

    assert_eq!(specs[1].index_name, "meds_washout_by_dmd");
    assert_eq!(specs[1].collection_path, FieldPath::fields(&[2]));
    assert_eq!(specs[1].kind, DeclaredDerivedIndexKind::WindowedIntervalSet);
    assert_eq!(specs[1].key_field_number, 1);
    assert_eq!(specs[1].start_ordinal_field_number, Some(2));
    assert_eq!(specs[1].end_ordinal_field_number, Some(3));
    assert_eq!(specs[1].source_plane.as_deref(), Some("clinical"));

    // Encode a PatientCutRecord to protobuf wire bytes, decode into ProtoArc, and verify derived proofs!
    let pool = DescriptorPool::decode(&fds_bytes).expect("DescriptorPool::decode");
    let desc = pool
        .message_by_name("protoarc.test.cut08.PatientCutRecord")
        .expect("PatientCutRecord descriptor");

    let med1 = protoarc_tree::FieldValue::Message(NodeRef::hot(ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([
            (1, protoarc_tree::FieldValue::string("DMD-ACE")),
            (2, protoarc_tree::FieldValue::Scalar(Scalar::Uint64(300))),
            (3, protoarc_tree::FieldValue::Scalar(Scalar::Uint64(330))),
        ]),
        Vec::new(),
    )));
    let ev1 = protoarc_tree::FieldValue::Message(NodeRef::hot(ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([
            (
                1,
                protoarc_tree::FieldValue::Scalar(Scalar::Uint64(44054006)),
            ),
            (2, protoarc_tree::FieldValue::Scalar(Scalar::Uint64(310))),
        ]),
        Vec::new(),
    )));
    let arc_orig = protoarc_tree::ProtoArc::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([
            (1, protoarc_tree::FieldValue::string("patient-001")),
            (
                2,
                protoarc_tree::FieldValue::map(std::collections::BTreeMap::from([(
                    MapKey::String("order-1".into()),
                    med1,
                )])),
            ),
            (3, protoarc_tree::FieldValue::repeated(vec![ev1])),
        ]),
        Vec::new(),
    );
    let wire_bytes =
        to_wire_with_scheme(&ExactScheme, &pool, desc, &arc_orig).expect("encode to wire");
    let arc_decoded =
        from_wire(&pool, desc, &wire_bytes, RedactionMode::None).expect("decode from wire");

    let idx = CommittedDerivedIndex::build(&arc_decoded, &specs, [0x77; 32], 1)
        .expect("build derived index from wire-decoded ProtoArc");
    let cut = idx.cut_commitment();
    let cut_digest = idx.cut_digest().unwrap();
    let cfg = provisional_chunk_config();

    let inc = idx
        .prove_inclusion("events_count_by_snomed", "44054006")
        .unwrap();
    assert_eq!(
        verify_cut_indexed_inclusion(
            cut_digest,
            &cut,
            "events_count_by_snomed",
            "44054006",
            1,
            &inc,
            &cfg
        ),
        Some(1)
    );
    let abs = idx
        .prove_absence("events_count_by_snomed", "99999999")
        .unwrap();
    assert!(verify_cut_indexed_absence(
        cut_digest,
        &cut,
        "events_count_by_snomed",
        "99999999",
        &abs,
        &cfg
    ));
    let wash = idx
        .prove_windowed_washout("meds_washout_by_dmd", "DMD-ACE", 340, 400)
        .unwrap();
    assert!(verify_cut_windowed_washout(
        cut_digest,
        &cut,
        "meds_washout_by_dmd",
        "DMD-ACE",
        340,
        400,
        &wash,
        &cfg
    ));
}
