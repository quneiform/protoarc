// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The root of a layout schema with its lowering.

mod common;

use buffa::Message;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use common::{abi_lowering, decode, named, placed_lowering, pool};
use protoarc_arcstar::{Lowering, RootError, check_lowering_root, lowering_root, schema_root};
use protoarc_layout::LayoutScheme;
use protoarc_tree::{Sha256Alg, TreeHash};

fn schema() -> FileDescriptorSet {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/layout-tests.fds"));
    FileDescriptorSet::decode_from_slice(bytes).expect("descriptor set")
}

/// `lowering` naming the schema, and the root of both.
fn rooted(mut lowering: Lowering) -> (Lowering, TreeHash) {
    let alg = Sha256Alg::new();
    let schema = schema_root(&alg, &schema()).expect("schema root");
    lowering.schema = schema.as_bytes().to_vec();
    let root = lowering_root(&alg, &lowering).expect("lowering root");
    (lowering, root)
}

#[test]
fn two_abis_of_one_schema_have_two_roots() {
    let alg = Sha256Alg::new();
    let (arm, arm_root) = rooted(abi_lowering(named("armv7-none-eabi").abi()));
    let (x86, x86_root) = rooted(abi_lowering(named("i386-unknown-linux-gnu").abi()));
    assert_eq!(arm.schema, x86.schema);
    assert_eq!(check_lowering_root(&alg, arm_root, &schema(), &arm), Ok(()));
    assert_eq!(check_lowering_root(&alg, x86_root, &schema(), &x86), Ok(()));
    assert_eq!(
        check_lowering_root(&alg, arm_root, &schema(), &x86),
        Err(RootError::OtherLowering {
            expected: arm_root,
            found: x86_root,
        })
    );
}

#[test]
fn the_schema_does_not_hold_the_lowering_file() {
    let files = schema().file;
    let names: Vec<_> = files.iter().filter_map(|f| f.name.as_deref()).collect();
    assert!(names.contains(&"protoarc/arcstar.proto"));
    assert!(!names.contains(&"protoarc/arcstar_lowering.proto"));
}

#[test]
fn a_placement_has_a_root_and_still_decodes() {
    let plain = placed_lowering(
        &[("Inner", 16)],
        &[("Inner", 1, 0, 16), ("Inner", 2, 64, 64)],
    );
    let (lowering, root) = rooted(plain.clone());
    let alg = Sha256Alg::new();
    assert_eq!(
        check_lowering_root(&alg, root, &schema(), &lowering),
        Ok(())
    );
    let node = |lowering| {
        let scheme = LayoutScheme::new(lowering).expect("scheme");
        let decoded = decode(&scheme, &pool(), "Inner", &[1; 16]).expect("decodes");
        decoded.node.tree_hash()
    };
    assert_eq!(node(lowering), node(plain));
}
