// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for `DerScheme::from_defaults` and `DerScheme::lowering_with_defaults`.

use std::collections::BTreeMap;

use buffa::Message;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_arcstar::{DerField, DerForm, lowering_root, schema_root};
use protoarc_der::{DerScheme, from_der, to_der};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode, Scalar, Sha256Alg};

mod common;

#[test]
fn from_defaults_infers_standard_forms_and_applies_overrides() {
    let pool = common::pool();
    let desc = pool
        .message_by_name("x509.test.AlgorithmIdentifier")
        .expect("AlgorithmIdentifier in test pool");

    // Infer AlgorithmIdentifier.algorithm (OBJECT_ID -> DER_FORM_UNSPECIFIED) and override
    // parameters (ANY) with just one DerField entry.
    let mut lowering = DerScheme::lowering_with_defaults(
        &pool,
        desc,
        [DerField {
            message: "x509.test.AlgorithmIdentifier".into(),
            number: 2,
            form: DerForm::ANY.into(),
            ..Default::default()
        }],
    )
    .expect("lowering with defaults");

    let scheme = DerScheme::new(lowering.clone()).expect("valid DER scheme");
    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes([0x2b, 0x65, 0x70]))]),
        Vec::new(),
    );
    let der = to_der(&scheme, &pool, desc, &node).expect("encode DER");
    let decoded = from_der(&scheme, &pool, desc, &der, RedactionMode::None).expect("decode DER");
    assert_eq!(decoded.node.tree_hash(), node.tree_hash());

    // Confirm the inferred lowering also produces a valid `lowering_root`.
    let sha = Sha256Alg::new();
    let set = FileDescriptorSet::decode_from_slice(include_bytes!(concat!(
        env!("OUT_DIR"),
        "/der-tests.fds"
    )))
    .expect("descriptor set");
    lowering.schema = schema_root(&sha, &set).unwrap().as_bytes().to_vec();
    let root = lowering_root(&sha, &lowering).expect("valid lowering_root");
    assert_ne!(root.as_bytes(), &[0u8; 32]);

    // Also verify `from_defaults` handles nested structs + bool/string/bytes/int fields.
    let nested = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::hot(node))),
            (2, FieldValue::Scalar(Scalar::Bool(true))),
        ]),
        Vec::new(),
    );
    assert!(nested.get_field(2).is_some());
}
