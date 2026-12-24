// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.6 integration tests in `protoarc-wire`:
//! - Extension `50402` (`[(protoarc.algebra) = ...]`) wire extraction from `FileDescriptorSet`
//! - Tier 1 native product composition (`ADD_I64`, `ADD_I64_VEC`, `ZSET_BYTES`, `MIN_U64`,
//!   `MAX_U64`, `BITSET_OR`, `SET_UNION`, `SATURATING_ADD_U64`) and class degradation
//! - Tier 2 `CustomAlgebraRegistry`, exhaustive `(a, b, c)` law verification (`verify_algebra_laws`)
//!   catching broken combiners with exact counterexamples, and `fold_canonical` order-independence
//! - Schema-driven `expand_positive_region` expanding finite message exclusions into positive paths
//!   while preserving open-collection exclusions in `guarded`.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet,
    MessageOptions,
};
use bytes::Bytes;
use protoarc_rule::{FieldPath, MapKey, PathStep, Scalar};
use protoarc_tree::{FieldValue, RegionMask};
use protoarc_wire::mask_algebra::{
    ALGEBRA_FIELD_OPTION_TAG, AlgebraClass, BuiltinFieldAlgebra, CustomAlgebraRegistry,
    MaskAlgebraError, ProductAlgebraEngine, ProductAlgebraPlan, RegisteredCustomAlgebra,
    expand_positive_region, extract_message_algebra_plan, fold_canonical, proto_arc_from_fields,
    verify_algebra_laws,
};
use protoarc_wire::proto::{
    BuiltinAlgebra as ProtoBuiltinAlgebra, FieldAlgebraOptions,
    field_algebra_options::Algebra as FieldAlgebraOneof,
};

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn field_options_with_algebra(
    builtin: ProtoBuiltinAlgebra,
    saturation_cap: Option<u64>,
) -> FieldOptions {
    let alg = FieldAlgebraOptions {
        algebra: Some(FieldAlgebraOneof::Builtin(builtin.into())),
        saturation_cap,
        ..Default::default()
    };
    let payload = alg.encode_to_vec();

    // Wire-encode length-delimited extension field `50402` into `FieldOptions`.
    let mut wire = Vec::new();
    encode_varint(((ALGEBRA_FIELD_OPTION_TAG as u64) << 3) | 2, &mut wire);
    encode_varint(payload.len() as u64, &mut wire);
    wire.extend_from_slice(&payload);
    FieldOptions::decode_from_slice(&wire).expect("decode FieldOptions with ext 50402")
}

fn field(
    name: &str,
    number: i32,
    label: Label,
    ty: FType,
    type_name: Option<&str>,
    options: Option<FieldOptions>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ty),
        type_name: type_name.map(str::to_string),
        json_name: Some(name.to_string()),
        options: options.into(),
        ..Default::default()
    }
}

#[test]
fn proto_extension_50402_extraction_and_tier1_product_dispatch() {
    let exposure_ledger = DescriptorProto {
        name: Some("ExposureLedger".into()),
        field: vec![
            field(
                "net_delta",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_INT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::ADD_I64,
                    None,
                )),
            ),
            field(
                "first_epoch",
                2,
                Label::LABEL_OPTIONAL,
                FType::TYPE_UINT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::MIN_U64,
                    None,
                )),
            ),
            field(
                "last_epoch",
                3,
                Label::LABEL_OPTIONAL,
                FType::TYPE_UINT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::MAX_U64,
                    None,
                )),
            ),
            field(
                "plane_bits",
                4,
                Label::LABEL_OPTIONAL,
                FType::TYPE_BYTES,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::BITSET_OR,
                    None,
                )),
            ),
            field(
                "tags",
                5,
                Label::LABEL_REPEATED,
                FType::TYPE_STRING,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::SET_UNION,
                    None,
                )),
            ),
            field(
                "capped_cost",
                6,
                Label::LABEL_OPTIONAL,
                FType::TYPE_UINT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::SATURATING_ADD_U64,
                    Some(100),
                )),
            ),
        ],
        ..Default::default()
    };

    let group_budget = DescriptorProto {
        name: Some("GroupBudget".into()),
        field: vec![
            field(
                "count",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_INT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::ADD_I64,
                    None,
                )),
            ),
            field(
                "rdp_vec",
                2,
                Label::LABEL_REPEATED,
                FType::TYPE_INT64,
                None,
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::ADD_I64_VEC,
                    None,
                )),
            ),
            field(
                "edits",
                3,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.disclosure.GroupBudget.EditsEntry"),
                Some(field_options_with_algebra(
                    ProtoBuiltinAlgebra::ZSET_BYTES,
                    None,
                )),
            ),
        ],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("disclosure.proto".into()),
            package: Some("acme.disclosure".into()),
            syntax: Some("proto3".into()),
            message_type: vec![exposure_ledger, group_budget],
            ..Default::default()
        }],
        ..Default::default()
    };

    let ledger_plan = extract_message_algebra_plan(&fds, "acme.disclosure.ExposureLedger")
        .expect("extract ExposureLedger plan");
    assert_eq!(ledger_plan.fields.len(), 6);
    assert_eq!(ledger_plan.product_class(), AlgebraClass::CommutativeMonoid);

    let group_plan = extract_message_algebra_plan(&fds, "acme.disclosure.GroupBudget")
        .expect("extract GroupBudget plan");
    assert_eq!(group_plan.product_class(), AlgebraClass::AbelianGroup);

    let registry = CustomAlgebraRegistry::new();
    let ledger_engine = ProductAlgebraEngine::new(&ledger_plan, &registry);

    let a = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Int64(5))),
        (2, FieldValue::Scalar(Scalar::Uint64(12))),
        (3, FieldValue::Scalar(Scalar::Uint64(20))),
        (4, FieldValue::Bytes(Bytes::from_static(&[0b0101]))),
        (
            5,
            FieldValue::Repeated(Arc::from(vec![
                FieldValue::String(Arc::from("clinical")),
                FieldValue::String(Arc::from("audit")),
            ])),
        ),
        (6, FieldValue::Scalar(Scalar::Uint64(70))),
    ]));
    let b = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Int64(-2))),
        (2, FieldValue::Scalar(Scalar::Uint64(4))),
        (3, FieldValue::Scalar(Scalar::Uint64(35))),
        (4, FieldValue::Bytes(Bytes::from_static(&[0b0011, 0b1000]))),
        (
            5,
            FieldValue::Repeated(Arc::from(vec![
                FieldValue::String(Arc::from("audit")),
                FieldValue::String(Arc::from("research")),
            ])),
        ),
        (6, FieldValue::Scalar(Scalar::Uint64(60))),
    ]));

    let combined = ledger_engine.combine(&a, &b).expect("combine ledger");
    assert_eq!(
        combined.root().get_field(1),
        Some(&FieldValue::Scalar(Scalar::Int64(3)))
    );
    assert_eq!(
        combined.root().get_field(2),
        Some(&FieldValue::Scalar(Scalar::Uint64(4)))
    );
    assert_eq!(
        combined.root().get_field(3),
        Some(&FieldValue::Scalar(Scalar::Uint64(35)))
    );
    assert_eq!(
        combined.root().get_field(4),
        Some(&FieldValue::Bytes(Bytes::from_static(&[0b0111, 0b1000])))
    );
    assert_eq!(
        combined.root().get_field(6),
        Some(&FieldValue::Scalar(Scalar::Uint64(100)))
    );

    // Negate and meet must fail closed on CommutativeMonoid.
    assert!(matches!(
        ledger_engine.negate(&combined),
        Err(MaskAlgebraError::UnsupportedClassOp {
            op: "negate",
            required: AlgebraClass::AbelianGroup,
            actual: AlgebraClass::CommutativeMonoid,
        })
    ));
    assert!(matches!(
        ledger_engine.meet(&a, &b),
        Err(MaskAlgebraError::UnsupportedClassOp {
            op: "meet",
            required: AlgebraClass::Lattice,
            actual: AlgebraClass::CommutativeMonoid,
        })
    ));

    // AbelianGroup product supports exact combine + negate cancellation to zero.
    let group_engine = ProductAlgebraEngine::new(&group_plan, &registry);
    let g1 = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Int64(7))),
        (
            2,
            FieldValue::Repeated(Arc::from(vec![
                FieldValue::Scalar(Scalar::Int64(10)),
                FieldValue::Scalar(Scalar::Int64(-4)),
            ])),
        ),
        (
            3,
            FieldValue::Map(Arc::new(BTreeMap::from([(
                MapKey::String("edit_a".into()),
                FieldValue::Scalar(Scalar::Int64(2)),
            )]))),
        ),
    ]));
    let neg_g1 = group_engine.negate(&g1).expect("negate group");
    let cancelled = group_engine.combine(&g1, &neg_g1).expect("cancel to zero");
    assert!(cancelled.root().fields().is_empty());

    // Pure Lattice product supports both combine (join) and meet.
    let lattice_plan = ProductAlgebraPlan::new("acme.LatticeOnly")
        .with_builtin(1, BuiltinFieldAlgebra::MinU64)
        .with_builtin(2, BuiltinFieldAlgebra::MaxU64)
        .with_builtin(3, BuiltinFieldAlgebra::BitsetOr);
    assert_eq!(lattice_plan.product_class(), AlgebraClass::Lattice);
    let lat_engine = ProductAlgebraEngine::new(&lattice_plan, &registry);
    let l1 = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Uint64(10))),
        (2, FieldValue::Scalar(Scalar::Uint64(5))),
        (3, FieldValue::Bytes(Bytes::from_static(&[0b0110]))),
    ]));
    let l2 = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Uint64(3))),
        (2, FieldValue::Scalar(Scalar::Uint64(9))),
        (3, FieldValue::Bytes(Bytes::from_static(&[0b0011]))),
    ]));
    let m = lat_engine.meet(&l1, &l2).expect("lattice meet");
    assert_eq!(
        m.root().get_field(1),
        Some(&FieldValue::Scalar(Scalar::Uint64(10)))
    );
    assert_eq!(
        m.root().get_field(2),
        Some(&FieldValue::Scalar(Scalar::Uint64(5)))
    );
    assert_eq!(
        m.root().get_field(3),
        Some(&FieldValue::Bytes(Bytes::from_static(&[0b0010])))
    );
}

#[test]
fn tier2_custom_algebra_law_verification_and_canonical_fold() {
    let valid_max = RegisteredCustomAlgebra {
        class: AlgebraClass::JoinSemilattice,
        combine_digest: vec![0x01; 32],
        identity_bytes: vec![0],
        combine: Arc::new(|a, b| Ok(vec![a[0].max(b[0])])),
        negate: None,
        meet: None,
    };
    let samples = vec![vec![0], vec![1], vec![7], vec![42], vec![255]];
    let receipt = verify_algebra_laws(&valid_max, &samples).expect("valid max passes all laws");
    assert_eq!(receipt.class, AlgebraClass::JoinSemilattice);
    assert_eq!(receipt.pairs_checked, 25);
    assert_eq!(receipt.triples_checked, 125);

    let f1 = fold_canonical(&valid_max, &[vec![7], vec![42], vec![1]]).unwrap();
    let f2 = fold_canonical(&valid_max, &[vec![1], vec![7], vec![42]]).unwrap();
    assert_eq!(f1, vec![42]);
    assert_eq!(f1, f2);

    // Non-commutative combiner must fail closed.
    let broken_non_comm = RegisteredCustomAlgebra {
        class: AlgebraClass::CommutativeMonoid,
        combine_digest: vec![0x02; 32],
        identity_bytes: vec![],
        combine: Arc::new(|a, b| {
            let mut out = a.to_vec();
            out.extend_from_slice(b);
            Ok(out)
        }),
        negate: None,
        meet: None,
    };
    let err = verify_algebra_laws(&broken_non_comm, &[vec![1], vec![2]])
        .expect_err("concatenation is not commutative");
    assert_eq!(err.expect("law violation").law, "commutativity");

    // Non-idempotent combiner declared as JoinSemilattice must fail closed.
    let broken_non_idem = RegisteredCustomAlgebra {
        class: AlgebraClass::JoinSemilattice,
        combine_digest: vec![0x03; 32],
        identity_bytes: vec![0],
        combine: Arc::new(|a, b| Ok(vec![a[0].wrapping_add(b[0])])),
        negate: None,
        meet: None,
    };
    let err2 = verify_algebra_laws(&broken_non_idem, &[vec![1], vec![2]])
        .expect_err("addition is not idempotent");
    assert_eq!(err2.expect("law violation").law, "idempotence");

    // Register valid custom combiner inside a mixed Tier 1 + Tier 2 ProductAlgebraPlan.
    let mut registry = CustomAlgebraRegistry::new();
    registry.register(valid_max);
    let mixed_plan = ProductAlgebraPlan::new("acme.Mixed")
        .with_builtin(1, BuiltinFieldAlgebra::MaxU64)
        .with_custom(
            2,
            AlgebraClass::JoinSemilattice,
            vec![0x01; 32],
            None,
            None,
            vec![0],
        );
    assert_eq!(mixed_plan.product_class(), AlgebraClass::JoinSemilattice);
    let engine = ProductAlgebraEngine::new(&mixed_plan, &registry);
    let m1 = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Uint64(5))),
        (2, FieldValue::Bytes(Bytes::from_static(&[11]))),
    ]));
    let m2 = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Uint64(2))),
        (2, FieldValue::Bytes(Bytes::from_static(&[99]))),
    ]));
    let out = engine.combine(&m1, &m2).expect("mixed Tier1+Tier2 combine");
    assert_eq!(
        out.root().get_field(1),
        Some(&FieldValue::Scalar(Scalar::Uint64(5)))
    );
    assert_eq!(
        out.root().get_field(2),
        Some(&FieldValue::Bytes(Bytes::from_static(&[99])))
    );
}

#[test]
fn schema_driven_expand_positive_region_handles_finite_and_open_exclusions() {
    let address = DescriptorProto {
        name: Some("Address".into()),
        field: vec![
            field(
                "street",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "city",
                2,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "postcode",
                3,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
        ],
        ..Default::default()
    };

    let scores_entry = DescriptorProto {
        name: Some("ScoresEntry".into()),
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        field: vec![
            field(
                "key",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "value",
                2,
                Label::LABEL_OPTIONAL,
                FType::TYPE_INT64,
                None,
                None,
            ),
        ],
        ..Default::default()
    };

    let patient = DescriptorProto {
        name: Some("Patient".into()),
        nested_type: vec![scores_entry],
        field: vec![
            field(
                "id",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_UINT64,
                None,
                None,
            ),
            field(
                "name",
                2,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "ssn",
                3,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "address",
                4,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".acme.ehr.Address"),
                None,
            ),
            field(
                "diagnoses",
                5,
                Label::LABEL_REPEATED,
                FType::TYPE_STRING,
                None,
                None,
            ),
            field(
                "scores",
                6,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.ehr.Patient.ScoresEntry"),
                None,
            ),
        ],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("ehr.proto".into()),
            package: Some("acme.ehr".into()),
            syntax: Some("proto3".into()),
            message_type: vec![address, patient],
            ..Default::default()
        }],
        ..Default::default()
    };
    let pool = DescriptorPool::new(fds).expect("pool");
    let patient_desc = pool
        .message_by_name("acme.ehr.Patient")
        .expect("Patient descriptor");

    // 1. Finite exclusion: Patient \ {ssn, address.postcode} -> 100% positive paths, 0 guarded.
    let ssn = FieldPath::new(vec![PathStep::field(3)]);
    let postcode = FieldPath::new(vec![PathStep::field(4), PathStep::field(3)]);
    let region1 = RegionMask::all()
        .difference(&RegionMask::from_path(&ssn))
        .difference(&RegionMask::from_path(&postcode));

    let exp1 = expand_positive_region(&region1, &pool, patient_desc);
    assert!(
        exp1.guarded.is_empty(),
        "finite message exclusions must expand without guarded entries"
    );
    assert!(!exp1.contains(&ssn));
    assert!(!exp1.contains(&postcode));
    assert!(exp1.contains(&FieldPath::new(vec![PathStep::field(1)])));
    assert!(exp1.contains(&FieldPath::new(vec![PathStep::field(2)])));
    assert!(exp1.contains(&FieldPath::new(vec![
        PathStep::field(4),
        PathStep::field(1)
    ])));
    assert!(exp1.contains(&FieldPath::new(vec![
        PathStep::field(4),
        PathStep::field(2)
    ])));
    assert!(exp1.contains(&FieldPath::new(vec![PathStep::field(5)])));
    assert!(exp1.contains(&FieldPath::new(vec![PathStep::field(6)])));

    // 2. Open-collection exclusion: Patient \ {scores["secret"]} -> non-map fields positive,
    //    scores \ {scores["secret"]} preserved in guarded.
    let secret_score = FieldPath::new(vec![PathStep::key(6, MapKey::String("secret".into()))]);
    let public_score = FieldPath::new(vec![PathStep::key(6, MapKey::String("public".into()))]);
    let region2 = RegionMask::all().difference(&RegionMask::from_path(&secret_score));
    let exp2 = expand_positive_region(&region2, &pool, patient_desc);
    assert_eq!(exp2.guarded.len(), 1);
    assert!(!exp2.contains(&secret_score));
    assert!(exp2.contains(&public_score));
    assert!(exp2.contains(&FieldPath::new(vec![PathStep::field(1)])));
    assert!(exp2.contains(&ssn));
}
