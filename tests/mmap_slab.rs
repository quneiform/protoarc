// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "mmap")]

use std::collections::BTreeMap;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    FieldDescriptorProto, FieldDescriptorProtoView, field_descriptor_proto,
};
use protoarc::{
    FieldPath, FieldValue, FrozenLeafExt, MemStore, NodeRef, ProtoArc, ProtoNode, RedactionMode,
    SlabBuilder, SlabPin, verify_proof,
};

#[test]
fn slab_pin_8_byte_alignment_and_zero_copy_slices() {
    let mut builder = SlabBuilder::new().expect("create temp slab builder");

    // Deliberately write unaligned-length byte leaves interleaved with f64 and u64 slices.
    let r_tiny = builder.push_bytes(b"a").unwrap();
    let floats = [1.25_f64, -3.5, 0.0, 42.0, std::f64::consts::PI];
    let r_floats = builder.push_f64_slice(&floats).unwrap();
    let r_three = builder.push_bytes(b"xyz").unwrap();
    let ints = [0_u64, 1, 0xdead_beef_cafe_babe, u64::MAX];
    let r_ints = builder.push_u64_slice(&ints).unwrap();

    let slab = builder.seal().expect("seal slab");
    let base_addr = slab.as_ptr() as usize;
    assert_eq!(base_addr % 8, 0, "mmap base must be 8-byte aligned");

    let leaf_tiny = slab.leaf(r_tiny).unwrap();
    let leaf_floats = slab.leaf(r_floats).unwrap();
    let leaf_three = slab.leaf(r_three).unwrap();
    let leaf_ints = slab.leaf(r_ints).unwrap();

    for leaf in [&leaf_tiny, &leaf_floats, &leaf_three, &leaf_ints] {
        assert_eq!(leaf.offset() % 8, 0);
        let ptr = leaf.as_bytes().as_ptr() as usize;
        assert_eq!(ptr % 8, 0);
        assert_eq!(ptr, base_addr + leaf.offset(), "must be zero-copy in slab");
    }

    assert_eq!(leaf_tiny.as_bytes(), b"a");
    assert!(leaf_tiny.as_f64_slice().is_none());
    assert!(leaf_tiny.as_u64_slice().is_none());

    assert_eq!(leaf_three.as_bytes(), b"xyz");
    assert!(leaf_three.as_f64_slice().is_none());

    let f64_view = leaf_floats.as_f64_slice().expect("aligned f64 slice");
    assert_eq!(f64_view, &floats);
    assert_eq!(
        f64_view.as_ptr() as usize,
        leaf_floats.as_bytes().as_ptr() as usize
    );

    let u64_view = leaf_ints.as_u64_slice().expect("aligned u64 slice");
    assert_eq!(u64_view, &ints);
    assert_eq!(
        u64_view.as_ptr() as usize,
        leaf_ints.as_bytes().as_ptr() as usize
    );
}

#[test]
fn frozen_bytes_and_inline_bytes_produce_identical_tree_hash() {
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    let frozen = SlabPin::freeze_bytes(&payload).expect("freeze_bytes succeeds");
    assert_eq!(frozen.as_bytes(), payload.as_slice());

    let mut child_inline = BTreeMap::new();
    child_inline.insert(1, FieldValue::bytes(&payload));
    let mut child_frozen = BTreeMap::new();
    child_frozen.insert(1, FieldValue::frozen_bytes(frozen.clone()));

    let mut root_inline = BTreeMap::new();
    root_inline.insert(1, FieldValue::bytes(&payload));
    root_inline.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            child_inline,
            vec![],
        ))),
    );

    let mut root_frozen = BTreeMap::new();
    root_frozen.insert(1, FieldValue::frozen_bytes(frozen));
    root_frozen.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            child_frozen,
            vec![],
        ))),
    );

    let arc_inline = ProtoArc::new(RedactionMode::None, root_inline, vec![]);
    let arc_frozen = ProtoArc::new(RedactionMode::None, root_frozen, vec![]);

    // Structural tree hashes and ProtoArc equality must be identical.
    assert_eq!(arc_inline.tree_hash(), arc_frozen.tree_hash());
    assert_eq!(arc_inline, arc_frozen);

    // Dehydrating the frozen tree and hydrating it back preserves exact tree hash.
    let store = MemStore::new();
    let root = arc_frozen.dehydrate(&store).unwrap();
    assert_eq!(root, arc_inline.tree_hash());
    let rehydrated = ProtoArc::from_cold(root, &store, RedactionMode::None)
        .unwrap()
        .hydrate_path(&FieldPath::fields(&[2, 1]), &store)
        .unwrap();
    assert_eq!(rehydrated.tree_hash(), arc_inline.tree_hash());

    // Merkle inclusion proof generated from the frozen tree verifies against inline root hash.
    let proof = arc_frozen.prove(&FieldPath::fields(&[2, 1])).unwrap();
    assert!(verify_proof(
        arc_inline.tree_hash(),
        &proof,
        RedactionMode::None
    ));
}

#[test]
fn frozen_leaf_as_buffa_view_borrows_zero_copy_from_slab_pin() {
    let msg = FieldDescriptorProto {
        name: Some("zero_copy_field_name".to_owned()),
        number: Some(42),
        label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
        r#type: Some(field_descriptor_proto::Type::TYPE_STRING),
        json_name: Some("zeroCopyFieldName".to_owned()),
        ..Default::default()
    };
    let encoded = msg.encode_to_vec();

    let frozen = SlabPin::freeze_bytes(&encoded).expect("freeze encoded message");
    let view: FieldDescriptorProtoView<'_> = frozen
        .as_buffa_view()
        .expect("as_buffa_view decodes zero-copy");

    assert_eq!(view.name, Some("zero_copy_field_name"));
    assert_eq!(view.number, Some(42));
    assert_eq!(view.json_name, Some("zeroCopyFieldName"));

    // Verify true zero-copy borrowing: `&str` slices point directly inside the mmap range.
    let slab_start = frozen.as_bytes().as_ptr() as usize;
    let slab_end = slab_start + frozen.len();
    let name_ptr = view.name.unwrap().as_ptr() as usize;
    let json_ptr = view.json_name.unwrap().as_ptr() as usize;
    assert!(
        (slab_start..slab_end).contains(&name_ptr),
        "view.name must borrow directly from SlabPin mmap"
    );
    assert!(
        (slab_start..slab_end).contains(&json_ptr),
        "view.json_name must borrow directly from SlabPin mmap"
    );
}

#[test]
fn slab_pin_handles_empty_slab_and_explicit_path() {
    let empty_slab = SlabBuilder::new().unwrap().seal().unwrap();
    assert!(empty_slab.is_empty());
    assert_eq!(empty_slab.as_bytes(), &[]);

    let path =
        std::env::temp_dir().join(format!("protoarc-explicit-slab-{}.bin", std::process::id()));
    let mut builder = SlabBuilder::at_path(&path).unwrap();
    let r = builder.push_u64_slice(&[7, 11, 13]).unwrap();
    let slab = builder.seal().unwrap();
    let leaf = slab.leaf(r).unwrap();
    assert_eq!(leaf.as_u64_slice(), Some(&[7, 11, 13][..]));

    drop(leaf);
    drop(slab);

    // Calling SlabBuilder::at_path a second time on the same path must succeed (permissions untouched).
    let mut builder2 = SlabBuilder::at_path(&path).unwrap();
    let r2 = builder2.push_f64_slice(&[1.5, -2.25]).unwrap();
    let slab2 = builder2.seal().unwrap();
    let leaf2 = slab2.leaf(r2).unwrap();
    assert_eq!(leaf2.as_f64_slice(), Some(&[1.5, -2.25][..]));
    // Verify little-endian encoding in the backing bytes.
    assert_eq!(&leaf2.as_bytes()[..8], &1.5_f64.to_le_bytes());

    // Empty slab must reject any non-empty LeafRef trying to read its internal mmap padding.
    let bad_ref = protoarc::LeafRef {
        offset: 0,
        len: 4,
        tree_hash: protoarc::TreeHash::ZERO,
    };
    assert!(matches!(
        empty_slab.leaf(bad_ref),
        Err(protoarc::SlabError::OutOfBounds {
            offset: 0,
            end: 4,
            slab_len: 0
        })
    ));

    // FrozenLeaf::into_bytes produces a zero-copy bytes::Bytes pointing directly into the SlabPin.
    let leaf_ptr = leaf2.as_bytes().as_ptr() as usize;
    let zero_copy_bytes = leaf2.into_bytes();
    assert_eq!(zero_copy_bytes.as_ptr() as usize, leaf_ptr);

    drop(zero_copy_bytes);
    drop(slab2);
    let _ = std::fs::remove_file(&path);
}
