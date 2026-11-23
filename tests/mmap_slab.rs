#![cfg(feature = "mmap")]

use std::collections::BTreeMap;

use protoarc::{
    FieldPath, FieldValue, MemStore, NodeRef, ProtoArc, ProtoNode, SlabBuilder, SlabPin, to_wire,
    verify_proof,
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
fn frozen_bytes_and_inline_bytes_produce_identical_canonical_digest() {
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    let frozen = SlabPin::freeze_bytes(&payload).expect("freeze_bytes succeeds");
    assert_eq!(frozen.as_bytes(), payload.as_slice());

    let mut child_inline = BTreeMap::new();
    child_inline.insert(1, FieldValue::bytes(&payload));
    let mut child_frozen = BTreeMap::new();
    child_frozen.insert(1, FieldValue::FrozenBytes(frozen.clone()));

    let mut root_inline = BTreeMap::new();
    root_inline.insert(1, FieldValue::bytes(&payload));
    root_inline.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(child_inline, vec![]))),
    );

    let mut root_frozen = BTreeMap::new();
    root_frozen.insert(1, FieldValue::FrozenBytes(frozen));
    root_frozen.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(child_frozen, vec![]))),
    );

    let arc_inline = ProtoArc::new(root_inline, vec![]);
    let arc_frozen = ProtoArc::new(root_frozen, vec![]);

    // Canonical digests and ProtoArc equality must be identical.
    assert_eq!(arc_inline.digest(), arc_frozen.digest());
    assert_eq!(arc_inline, arc_frozen);

    // Wire encoding must also be byte-for-byte identical.
    assert_eq!(to_wire(&arc_inline).unwrap(), to_wire(&arc_frozen).unwrap());

    // Dehydrating the frozen tree and hydrating it back preserves exact digest.
    let store = MemStore::new();
    let root = arc_frozen.dehydrate(&store);
    assert_eq!(root, arc_inline.digest());
    let rehydrated = ProtoArc::from_cold(root, &store)
        .unwrap()
        .hydrate_path(&FieldPath::fields(&[2, 1]), &store)
        .unwrap();
    assert_eq!(rehydrated.digest(), arc_inline.digest());

    // Merkle inclusion proof generated from the frozen tree verifies against inline root digest.
    let proof = arc_frozen.prove(&FieldPath::fields(&[2, 1])).unwrap();
    assert!(verify_proof(arc_inline.digest(), &proof));
}

#[test]
fn slab_pin_handles_empty_slab_and_explicit_path() {
    let empty_slab = SlabBuilder::new().unwrap().seal().unwrap();
    assert!(empty_slab.is_empty());
    assert_eq!(empty_slab.as_bytes(), &[]);

    let path = std::env::temp_dir().join(format!(
        "protoarc-explicit-slab-{}.bin",
        std::process::id()
    ));
    let mut builder = SlabBuilder::at_path(&path).unwrap();
    let r = builder.push_u64_slice(&[7, 11, 13]).unwrap();
    let slab = builder.seal().unwrap();
    let leaf = slab.leaf(r).unwrap();
    assert_eq!(leaf.as_u64_slice(), Some(&[7, 11, 13][..]));

    drop(leaf);
    drop(slab);
    let _ = std::fs::remove_file(&path);
}
