// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The trees of the format v2 migration fixture.
//!
//! This file compiles against the historical format-v2 revision, where
//! `tests/write_v2_fixture.rs` dehydrated each tree into the checked-in sealed slab directory,
//! and against today's protoarc (format v3), where `tests/migrate_v2.rs` builds the same
//! values directly and compares roots with the migrated ones. Keep it to API both have.
//!
//! The trees are the spec vectors' values (`protoarc-rule/tests/spec_vectors.rs`) given real
//! children where a vector named a bare digest, and trees from the tree tests
//! (`v2_tree_and_map.rs`, `v2_refused.rs`, `proto_draft.rs`), plus lists below, at and above
//! format v3's inline threshold (16), which format v2 kept inline and format v3 commits as list
//! collections.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{AlgorithmId, ChunkTreeConfig, RuleHasher, WireType};
use protoarc_tree::{
    FieldValue, MapKey, NodeKind, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, UnknownField,
};
use sha2::Digest as _;

/// The second algorithm of `v2_tree_and_map.rs` (an unnamed id 2 over a prefixed SHA-256).
#[derive(Debug, Clone)]
pub struct AltTestHasher(sha2::Sha256);

impl RuleHasher for AltTestHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(2) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };

    fn new() -> Self {
        let mut h = sha2::Sha256::new();
        h.update(b"alt-test-alg-2:");
        Self(h)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Which algorithm a fixture tree is committed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Sha256,
    Alt,
}

impl Alg {
    pub fn name(self) -> &'static str {
        match self {
            Alg::Sha256 => "sha256",
            Alg::Alt => "alt2",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "sha256" => Alg::Sha256,
            "alt2" => Alg::Alt,
            other => panic!("unknown fixture algorithm {other}"),
        }
    }
}

pub struct FixtureTree {
    pub name: &'static str,
    pub alg: Alg,
    pub chunk_config: ChunkTreeConfig,
    pub tree: ProtoArc,
}

fn cfg(inline: usize, chunk: usize, arity: usize) -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: inline,
        chunk_size: chunk,
        arity,
    }
}

fn node(
    kind: NodeKind,
    fields: Vec<(u32, FieldValue)>,
    unknown: Vec<UnknownField>,
    c: ChunkTreeConfig,
) -> ProtoNode {
    ProtoNode::with_chunk_config(
        kind,
        RedactionMode::None,
        fields.into_iter().collect(),
        unknown,
        c,
    )
    .unwrap()
}

fn msg(fields: Vec<(u32, FieldValue)>, c: ChunkTreeConfig) -> ProtoNode {
    node(NodeKind::Message, fields, Vec::new(), c)
}

fn hot(n: ProtoNode) -> FieldValue {
    FieldValue::Message(NodeRef::hot(n))
}

fn i32s(range: std::ops::Range<i32>) -> FieldValue {
    FieldValue::repeated(
        range
            .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
            .collect(),
    )
}

fn arc(n: ProtoNode) -> ProtoArc {
    ProtoArc::from_node(Arc::new(n))
}

/// spec vector 2: `Sub { x: 7, y: "0123456789abcdef" }`.
fn spec_sub(c: ChunkTreeConfig) -> ProtoNode {
    msg(
        vec![
            (1, FieldValue::Scalar(Scalar::Int32(7))),
            (2, FieldValue::string("0123456789abcdef")),
        ],
        c,
    )
}

/// spec vector 3's node of every value kind.
fn spec_all_types(c: ChunkTreeConfig) -> ProtoNode {
    let fields = vec![
        (1, FieldValue::Scalar(Scalar::Bool(true))),
        (2, FieldValue::Scalar(Scalar::Int32(-7))),
        (3, FieldValue::Scalar(Scalar::Int64(i64::MIN))),
        (4, FieldValue::Scalar(Scalar::Uint32(42))),
        (5, FieldValue::Scalar(Scalar::Uint64(u64::MAX))),
        (6, FieldValue::Scalar(Scalar::Float(-0.0))),
        (7, FieldValue::Scalar(Scalar::Double(3.5))),
        (8, FieldValue::Scalar(Scalar::Enum(-1))),
        (9, FieldValue::bytes(b"0123456789")),
        (10, FieldValue::string("abcdefghijkl")),
        (11, i32s(1..3)),
        (
            12,
            FieldValue::map(BTreeMap::from([
                (MapKey::from("a"), FieldValue::Scalar(Scalar::Int32(1))),
                (MapKey::from("b"), FieldValue::Scalar(Scalar::Int32(2))),
            ])),
        ),
    ];
    node(
        NodeKind::Message,
        fields,
        vec![UnknownField::new(99, WireType::Varint, vec![0x2a])],
        c,
    )
}

/// Every fixture tree, in a fixed order.
pub fn fixture_trees() -> Vec<FixtureTree> {
    let spec = cfg(64, 32, 4);
    let small = cfg(8, 4, 2);
    let prov = cfg(256, 4096, 4);
    let mut out = Vec::new();
    let mut push = |name, alg, chunk_config, tree| {
        out.push(FixtureTree {
            name,
            alg,
            chunk_config,
            tree,
        })
    };

    // Spec vectors.
    push("spec-empty", Alg::Sha256, spec, arc(msg(Vec::new(), spec)));
    push("spec-sub", Alg::Sha256, spec, arc(spec_sub(spec)));
    push(
        "spec-bucket",
        Alg::Sha256,
        spec,
        arc(node(
            NodeKind::Bucket,
            vec![(1, hot(spec_sub(spec)))],
            Vec::new(),
            spec,
        )),
    );
    for (name, v) in [
        ("spec-double-neg-zero", Scalar::Double(-0.0)),
        (
            "spec-double-nan1",
            Scalar::Double(f64::from_bits(0x7ff8_0000_0000_0001)),
        ),
        (
            "spec-float-nan2",
            Scalar::Float(f32::from_bits(0x7fc0_0002)),
        ),
    ] {
        push(
            name,
            Alg::Sha256,
            spec,
            arc(msg(vec![(1, FieldValue::Scalar(v))], spec)),
        );
    }
    push(
        "spec-all-types",
        Alg::Sha256,
        small,
        arc(spec_all_types(small)),
    );
    push(
        "spec-all-types-alt",
        Alg::Alt,
        small,
        arc(spec_all_types(small)),
    );
    push(
        "spec-proof-tree",
        Alg::Sha256,
        small,
        arc(msg(
            vec![
                (1, FieldValue::Scalar(Scalar::Uint32(10))),
                (2, FieldValue::bytes(vec![0x77u8; 64])),
                (3, FieldValue::string("z".repeat(64))),
                (
                    4,
                    FieldValue::map(BTreeMap::from([
                        (MapKey::from("k1"), FieldValue::Scalar(Scalar::Int32(1))),
                        (MapKey::from("k3"), FieldValue::Scalar(Scalar::Int32(3))),
                    ])),
                ),
            ],
            small,
        )),
    );

    // Tree tests.
    // v2_refused.rs: a bucket over a message whose 10-byte value is a two-level chunk tree.
    push(
        "tree-v2-refused",
        Alg::Sha256,
        small,
        arc(node(
            NodeKind::Bucket,
            vec![(
                1,
                hot(msg(
                    vec![
                        (1, FieldValue::Scalar(Scalar::Int32(7))),
                        (2, FieldValue::bytes(b"0123456789")),
                    ],
                    small,
                )),
            )],
            Vec::new(),
            small,
        )),
    );
    // v2_tree_and_map.rs: a root over a child message, under both algorithms.
    let child_and_root = |c| {
        msg(
            vec![
                (1, FieldValue::Scalar(Scalar::Int32(7))),
                (2, hot(msg(vec![(1, FieldValue::string("child-value"))], c))),
            ],
            c,
        )
    };
    push("tree-child", Alg::Sha256, prov, arc(child_and_root(prov)));
    push("tree-child-alt", Alg::Alt, prov, arc(child_and_root(prov)));
    // Three levels of messages, maps of messages, map keys of every kind.
    let leaf = |i: i32| msg(vec![(1, FieldValue::Scalar(Scalar::Int32(i)))], small);
    push(
        "tree-nested-maps",
        Alg::Sha256,
        small,
        arc(msg(
            vec![
                (
                    1,
                    hot(msg(
                        vec![(
                            1,
                            hot(msg(vec![(5, FieldValue::string("deep value"))], small)),
                        )],
                        small,
                    )),
                ),
                (
                    2,
                    FieldValue::map(BTreeMap::from([
                        (MapKey::from("x"), hot(leaf(1))),
                        (MapKey::from("y"), hot(leaf(2))),
                    ])),
                ),
                (
                    3,
                    FieldValue::map(BTreeMap::from([(
                        MapKey::Bool(true),
                        FieldValue::bytes(b"long enough to chunk"),
                    )])),
                ),
                (
                    4,
                    FieldValue::map(BTreeMap::from([
                        (MapKey::Int(-3), FieldValue::string("s")),
                        (MapKey::Int(5), FieldValue::string("five")),
                    ])),
                ),
                (
                    5,
                    FieldValue::map(BTreeMap::from([(
                        MapKey::Uint(9),
                        FieldValue::Scalar(Scalar::Uint64(9)),
                    )])),
                ),
            ],
            small,
        )),
    );
    // Lists below, at and above format v3's inline threshold of 16.
    push(
        "tree-lists",
        Alg::Sha256,
        small,
        arc(msg(
            vec![
                (1, i32s(0..15)),
                (2, i32s(0..16)),
                (3, i32s(0..17)),
                (4, i32s(0..300)),
                (
                    5,
                    FieldValue::repeated((0..40).map(|i| hot(leaf(i))).collect()),
                ),
                (
                    6,
                    FieldValue::repeated(
                        (0..20)
                            .map(|i| FieldValue::string(format!("element {i:02} of a list")))
                            .collect(),
                    ),
                ),
                (
                    7,
                    FieldValue::repeated(
                        (0..18u8)
                            .map(|i| FieldValue::bytes(vec![i; i as usize]))
                            .collect(),
                    ),
                ),
            ],
            small,
        )),
    );
    push(
        "tree-lists-alt",
        Alg::Alt,
        small,
        arc(msg(
            vec![
                (1, i32s(0..17)),
                (
                    2,
                    FieldValue::repeated((0..21).map(|i| hot(leaf(i))).collect()),
                ),
            ],
            small,
        )),
    );
    // proto_draft.rs: a log, a nested message and a large payload under the provisional
    // configuration.
    push(
        "tree-draft",
        Alg::Sha256,
        prov,
        arc(msg(
            vec![
                (1, FieldValue::Scalar(Scalar::Uint64(0))),
                (2, FieldValue::string("rust")),
                (
                    3,
                    FieldValue::repeated(
                        (0..33)
                            .map(|i| FieldValue::string(format!("entry {i}")))
                            .collect(),
                    ),
                ),
                (
                    4,
                    FieldValue::bytes((0..20_000u32).map(|i| (i * 7) as u8).collect::<Vec<_>>()),
                ),
                (5, hot(msg(vec![(1, FieldValue::string("fixture"))], prov))),
            ],
            prov,
        )),
    );
    out
}
