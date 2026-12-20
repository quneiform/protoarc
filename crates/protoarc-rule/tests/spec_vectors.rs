// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "alloc")]

use std::collections::BTreeMap;

use protoarc_rule::{
    AlgorithmId, Blake3Alg, Blake3Hasher, ChunkTreeConfig, CollectionProof, CollectionSiblings,
    DecodedValue, FieldKindTag, FieldPath, FieldProof, FieldVisitor, HashAlgorithm, HasherAlg,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapEntryVisitor, MapFieldAbsenceProof, MapKey, MapKeyRef, MapView,
    NodeKind, NodeView, PathStep, ProofStep, ProofValue, ProtoArcProfile, RedactionMode,
    RepeatedView, RuleError, RuleHasher, RuleHasherAlg, Scalar, Sha256Alg, Sha256Hasher,
    TAG_PH_LIST_CHUNK, TAG_PH_LIST_NODE, TAG_PH_LIST_ROOT, TAG_PH_MAP_ENTRY, TAG_PH_MESSAGE,
    TAG_PH_VALUE, TAG_PROFILE_ALGS, TreeHash, UnknownField, UnknownVisitor, UpdateWitness,
    ValueVisitor, VecSink, WireType, WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit,
    WitnessNode, WitnessOp, decode_node_block, decode_node_body, encode_node_block,
    hash_bytes_leaf, hash_bytes_value, hash_collection_root, hash_collection_root_with, hash_node,
    hash_node_dyn, hash_string_leaf, hash_string_value, keyed_map_radix, verify_and_update_batch,
    verify_and_update_batch_sha256, verify_and_update_keyed_map,
    verify_and_update_keyed_map_sha256, verify_and_update_root_sha256, verify_collection_proof,
    verify_keyed_map_absence, verify_keyed_map_inclusion, verify_map_field_absence, verify_proof,
    verify_stored_block, write_node_body,
};
use sha2::Digest as _;

// Test-only unnamed secondary RuleHasher (custom AlgorithmId(255); BLAKE3 took 2 in
// to verify multi-algorithm parameterization over an id no algorithm is named for.
#[derive(Debug, Clone)]
struct AltTestHasher(sha2::Sha256);

impl RuleHasher for AltTestHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(255) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };

    fn new() -> Self {
        let mut h = sha2::Sha256::new();
        h.update(b"alt-alg-2:");
        Self(h)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

struct OwnedNode {
    kind: NodeKind,
    fields: BTreeMap<u32, OwnedValue>,
    unknown: Vec<UnknownField>,
}

#[derive(Clone)]
enum OwnedValue {
    Scalar(Scalar),
    Bytes(Vec<u8>),
    String(String),
    MessageDigest([u8; 32]),
    Repeated(Vec<OwnedValue>),
    Map(BTreeMap<MapKey, OwnedValue>),
    /// A hidden value: its kind and value digest.
    Stub(FieldKindTag, [u8; 32]),
}

struct OwnedRepeated<'a>(&'a [OwnedValue]);
struct OwnedMap<'a>(&'a BTreeMap<MapKey, OwnedValue>);

impl NodeView<[u8; 32]> for OwnedNode {
    fn kind(&self) -> NodeKind {
        self.kind
    }
    fn field_count(&self) -> usize {
        self.fields.len()
    }
    fn visit_fields<V: FieldVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&n, v) in &self.fields {
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(n, *s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(n, b)?,
                OwnedValue::String(s) => visitor.visit_string(n, s)?,
                OwnedValue::MessageDigest(d) => visitor.visit_message_digest(n, *d)?,
                OwnedValue::Repeated(items) => visitor.visit_repeated(n, &OwnedRepeated(items))?,
                OwnedValue::Map(entries) => visitor.visit_map(n, &OwnedMap(entries))?,
                OwnedValue::Stub(k, d) => visitor.visit_stub(n, *k, *d)?,
            }
        }
        Ok(())
    }
    fn unknown_count(&self) -> usize {
        self.unknown.len()
    }
    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in &self.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

impl NodeView<TreeHash> for OwnedNode {
    fn kind(&self) -> NodeKind {
        self.kind
    }
    fn field_count(&self) -> usize {
        self.fields.len()
    }
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&n, v) in &self.fields {
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(n, *s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(n, b)?,
                OwnedValue::String(s) => visitor.visit_string(n, s)?,
                OwnedValue::MessageDigest(d) => {
                    visitor.visit_message_digest(n, TreeHash::sha256(*d))?
                }
                OwnedValue::Repeated(items) => visitor.visit_repeated(n, &OwnedRepeated(items))?,
                OwnedValue::Map(entries) => visitor.visit_map(n, &OwnedMap(entries))?,
                OwnedValue::Stub(k, d) => visitor.visit_stub(n, *k, TreeHash::sha256(*d))?,
            }
        }
        Ok(())
    }
    fn unknown_count(&self) -> usize {
        self.unknown.len()
    }
    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in &self.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

impl RepeatedView<[u8; 32]> for OwnedRepeated<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_items<V: ValueVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for v in self.0 {
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(*s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(b)?,
                OwnedValue::String(s) => visitor.visit_string(s)?,
                OwnedValue::MessageDigest(d) => visitor.visit_message_digest(*d)?,
                OwnedValue::Stub(k, d) => visitor.visit_stub(*k, *d)?,
                OwnedValue::Repeated(_) | OwnedValue::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

impl RepeatedView<TreeHash> for OwnedRepeated<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for v in self.0 {
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(*s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(b)?,
                OwnedValue::String(s) => visitor.visit_string(s)?,
                OwnedValue::MessageDigest(d) => {
                    visitor.visit_message_digest(TreeHash::sha256(*d))?
                }
                OwnedValue::Stub(k, d) => visitor.visit_stub(*k, TreeHash::sha256(*d))?,
                OwnedValue::Repeated(_) | OwnedValue::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

impl MapView<[u8; 32]> for OwnedMap<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_entries<V: MapEntryVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (k, v) in self.0 {
            visitor.begin_entry(k.as_ref())?;
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(*s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(b)?,
                OwnedValue::String(s) => visitor.visit_string(s)?,
                OwnedValue::MessageDigest(d) => visitor.visit_message_digest(*d)?,
                OwnedValue::Stub(k, d) => visitor.visit_stub(*k, *d)?,
                OwnedValue::Repeated(_) | OwnedValue::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

impl MapView<TreeHash> for OwnedMap<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (k, v) in self.0 {
            visitor.begin_entry(k.as_ref())?;
            match v {
                OwnedValue::Scalar(s) => visitor.visit_scalar(*s)?,
                OwnedValue::Bytes(b) => visitor.visit_bytes(b)?,
                OwnedValue::String(s) => visitor.visit_string(s)?,
                OwnedValue::MessageDigest(d) => {
                    visitor.visit_message_digest(TreeHash::sha256(*d))?
                }
                OwnedValue::Stub(k, d) => visitor.visit_stub(*k, TreeHash::sha256(*d))?,
                OwnedValue::Repeated(_) | OwnedValue::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[test]
fn spec_vector_empty_and_sub_message_exact_bytes() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();

    // 1. Empty message
    let empty = OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::new(),
        unknown: Vec::new(),
    };
    let empty_block = encode_node_block(&empty, &cfg, RedactionMode::None).unwrap();
    assert_eq!(empty_block, b"PA3M\x00\x00");
    let empty_hash = hash_node::<Sha256Hasher>(&empty, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        empty_hash,
        <[u8; 32]>::from(sha2::Sha256::digest(b"protoarc:v3:message\x00\x00"))
    );
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(empty_hash),
            &empty_block,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Ok(NodeKind::Message)
    );
    let decoded = decode_node_block(&empty_block, Some(64)).unwrap();
    assert_eq!(decoded.kind, NodeKind::Message);
    assert!(decoded.fields.is_empty());
    assert!(decoded.unknown.is_empty());

    // 2. Sub { x: 7, y: "0123456789abcdef" }
    let mut sub_fields = BTreeMap::new();
    sub_fields.insert(1, OwnedValue::Scalar(Scalar::Int32(7)));
    sub_fields.insert(2, OwnedValue::String("0123456789abcdef".to_owned()));
    let sub = OwnedNode {
        kind: NodeKind::Message,
        fields: sub_fields,
        unknown: Vec::new(),
    };

    let mut sink = VecSink::default();
    write_node_body::<Sha256Hasher>(&sub, &cfg, RedactionMode::None, &mut sink).unwrap();
    assert_eq!(sink.0.len(), 27);
    assert_eq!(
        to_hex(&sink.0),
        "02010207000000020b103031323334353637383961626364656600"
    );

    let block = encode_node_block(&sub, &cfg, RedactionMode::None).unwrap();
    assert_eq!(block.len(), 31);
    assert_eq!(&block[..4], b"PA3M");
    assert_eq!(&block[4..], &sink.0[..]);

    let sub_hash = hash_node::<Sha256Hasher>(&sub, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&sub_hash),
        "270688feb86868768859e3cd20d7353ba8287c16838afda8b49c0348aec6f31c"
    );
    assert_eq!(
        hash_node_dyn(&Sha256Alg::new(), &cfg, RedactionMode::None, &sub).unwrap(),
        TreeHash::sha256(sub_hash)
    );
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(sub_hash),
            &block,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Ok(NodeKind::Message)
    );
    let decoded_sub = decode_node_block(&block, Some(64)).unwrap();
    assert_eq!(
        decoded_sub.fields.get(&1),
        Some(&DecodedValue::Scalar(Scalar::Int32(7)))
    );
    assert_eq!(
        decoded_sub.fields.get(&2),
        Some(&DecodedValue::StringInline("0123456789abcdef".to_owned()))
    );
}

#[test]
fn spec_vector_bucket_magic_and_exact_bit_floats() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();

    // Bucket block uses PA3B magic and protoarc:v3:bucket domain tag.
    let mut fields = BTreeMap::new();
    fields.insert(1, OwnedValue::MessageDigest([0x11; 32]));
    let bucket = OwnedNode {
        kind: NodeKind::Bucket,
        fields,
        unknown: Vec::new(),
    };
    let bblock = encode_node_block(&bucket, &cfg, RedactionMode::None).unwrap();
    assert_eq!(&bblock[..4], b"PA3B");
    let bhash = hash_node::<Sha256Hasher>(&bucket, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(bhash),
            &bblock,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Ok(NodeKind::Bucket)
    );

    // Exact-bit floats (+0.0, -0.0, NaN1, NaN2) for both f32 and f64.
    let f64_vals = [
        0.0_f64,
        -0.0_f64,
        f64::from_bits(0x7ff8_0000_0000_0001),
        f64::from_bits(0x7ff8_0000_0000_0002),
    ];
    let mut f64_hashes = Vec::new();
    for v in f64_vals {
        let node = OwnedNode {
            kind: NodeKind::Message,
            fields: BTreeMap::from([(1, OwnedValue::Scalar(Scalar::Double(v)))]),
            unknown: Vec::new(),
        };
        f64_hashes.push(hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap());
    }
    for i in 0..f64_hashes.len() {
        for j in (i + 1)..f64_hashes.len() {
            assert_ne!(f64_hashes[i], f64_hashes[j]);
        }
    }

    let f32_vals = [
        0.0_f32,
        -0.0_f32,
        f32::from_bits(0x7fc0_0001),
        f32::from_bits(0x7fc0_0002),
    ];
    let mut f32_hashes = Vec::new();
    for v in f32_vals {
        let node = OwnedNode {
            kind: NodeKind::Message,
            fields: BTreeMap::from([(1, OwnedValue::Scalar(Scalar::Float(v)))]),
            unknown: Vec::new(),
        };
        f32_hashes.push(hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap());
    }
    for i in 0..f32_hashes.len() {
        for j in (i + 1)..f32_hashes.len() {
            assert_ne!(f32_hashes[i], f32_hashes[j]);
        }
    }
}

#[test]
fn spec_vector_all_types_chunk_trees_and_multi_algorithm_roots() {
    let cfg_small = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let cfg_large = ChunkTreeConfig::new(1024, 256, 4).unwrap();

    // Chunk tree vs inline & [] vs [empty] non-collision.
    let data10 = b"0123456789";
    let d_chunked = hash_bytes_value::<Sha256Hasher>(data10, &cfg_small).unwrap();
    let d_inline = hash_bytes_value::<Sha256Hasher>(data10, &cfg_large).unwrap();
    assert_ne!(d_chunked, d_inline);

    let s_chunked = hash_string_value::<Sha256Hasher>("0123456789", &cfg_small).unwrap();
    assert_ne!(d_chunked, s_chunked);

    // Invalid ChunkTreeConfig rejected.
    assert_eq!(
        ChunkTreeConfig::new(8, 0, 2),
        Err(RuleError::InvalidChunkConfig)
    );
    assert_eq!(
        ChunkTreeConfig::new(8, 4, 1),
        Err(RuleError::InvalidChunkConfig)
    );

    // All 8 scalar kinds + bytes + string + repeated + map + unknown.
    let mut fields = BTreeMap::new();
    fields.insert(1, OwnedValue::Scalar(Scalar::Bool(true)));
    fields.insert(2, OwnedValue::Scalar(Scalar::Int32(-7)));
    fields.insert(3, OwnedValue::Scalar(Scalar::Int64(i64::MIN)));
    fields.insert(4, OwnedValue::Scalar(Scalar::Uint32(42)));
    fields.insert(5, OwnedValue::Scalar(Scalar::Uint64(u64::MAX)));
    fields.insert(6, OwnedValue::Scalar(Scalar::Float(-0.0)));
    fields.insert(7, OwnedValue::Scalar(Scalar::Double(3.5)));
    fields.insert(8, OwnedValue::Scalar(Scalar::Enum(-1)));
    fields.insert(9, OwnedValue::Bytes(data10.to_vec()));
    fields.insert(10, OwnedValue::String("abcdefghijkl".to_owned()));
    fields.insert(
        11,
        OwnedValue::Repeated(vec![
            OwnedValue::Scalar(Scalar::Int32(1)),
            OwnedValue::Scalar(Scalar::Int32(2)),
        ]),
    );
    fields.insert(
        12,
        OwnedValue::Map(BTreeMap::from([
            (MapKey::from("a"), OwnedValue::Scalar(Scalar::Int32(1))),
            (MapKey::from("b"), OwnedValue::Scalar(Scalar::Int32(2))),
        ])),
    );
    let node = OwnedNode {
        kind: NodeKind::Message,
        fields,
        unknown: vec![UnknownField::new(99, WireType::Varint, vec![0x2a])],
    };

    let block = encode_node_block(&node, &cfg_small, RedactionMode::None).unwrap();
    let sha_digest = hash_node::<Sha256Hasher>(&node, &cfg_small, RedactionMode::None).unwrap();
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(sha_digest),
            &block,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Ok(NodeKind::Message)
    );
    let decoded = decode_node_block(&block, Some(64)).unwrap();
    assert_eq!(
        decoded.fields.get(&9),
        Some(&DecodedValue::BytesTree(d_chunked))
    );
    assert_eq!(decoded.unknown.len(), 1);

    // Multi-algorithm root differs from SHA-256 and encodes its own PA3B/PA3M block.
    let alt_alg = RuleHasherAlg::<AltTestHasher>::new();
    let alt_root = hash_node_dyn(&alt_alg, &cfg_small, RedactionMode::None, &node).unwrap();
    assert_eq!(alt_root.algorithm_id().as_u8(), 255);
    assert_eq!(alt_root.try_algorithm(), None);
    assert_ne!(alt_root.as_bytes(), &sha_digest);

    // Collection root non-collision.
    let c0 = hash_collection_root(0, None).unwrap();
    let c1 = hash_collection_root(1, Some(TreeHash::sha256(sha_digest))).unwrap();
    assert_ne!(c0, c1);
    assert_eq!(HashAlgorithm::Sha256.as_str(), "sha256");
}

#[test]
fn spec_vector_proofs_map_absence_and_update_witnesses() {
    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let big_bytes = vec![0x77u8; 64];
    let big_digest = hash_bytes_leaf(&big_bytes, &cfg).unwrap();
    let big_str = "z".repeat(64);
    let big_str_digest = hash_string_leaf(&big_str, &cfg).unwrap();

    let node = OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([
            (1, OwnedValue::Scalar(Scalar::Uint32(10))),
            (2, OwnedValue::Bytes(big_bytes.clone())),
            (3, OwnedValue::String(big_str.clone())),
            (
                4,
                OwnedValue::Map(BTreeMap::from([
                    (MapKey::from("k1"), OwnedValue::Scalar(Scalar::Int32(1))),
                    (MapKey::from("k3"), OwnedValue::Scalar(Scalar::Int32(3))),
                ])),
            ),
        ]),
        unknown: Vec::new(),
    };
    let old_root =
        TreeHash::sha256(hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap());

    // 1. FieldProof with BytesDigest & StringDigest redaction (no salt).
    let proof = FieldProof {
        path: FieldPath::fields(&[1]),
        value: ProofValue::Scalar(Scalar::Uint32(10)),
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::field(1),
            sibling_fields: BTreeMap::from([
                (
                    2,
                    ProofValue::Stub {
                        kind: FieldKindTag::BytesTree,
                        digest: big_digest,
                    },
                ),
                (
                    3,
                    ProofValue::Stub {
                        kind: FieldKindTag::StringTree,
                        digest: big_str_digest,
                    },
                ),
                (
                    4,
                    ProofValue::Map(BTreeMap::from([
                        (MapKey::from("k1"), ProofValue::Scalar(Scalar::Int32(1))),
                        (MapKey::from("k3"), ProofValue::Scalar(Scalar::Int32(3))),
                    ])),
                ),
            ]),
            collection_siblings: CollectionSiblings::None,
            unknown: Vec::new(),
        }],
    };
    assert!(verify_proof(old_root, &proof, &cfg, RedactionMode::None));

    // CollectionProof wrapper
    let col_root = hash_collection_root(1, Some(old_root)).unwrap();
    let cproof = CollectionProof {
        len: 1,
        root_hash: old_root,
        proof: proof.clone(),
    };
    assert!(verify_collection_proof(col_root, &cproof, &cfg));

    // 2. MapFieldAbsenceProof (both EntryAbsent and FieldAbsent).
    let abs_entry = MapFieldAbsenceProof::EntryAbsent {
        path_to_map: FieldPath::fields(&[4]),
        target_key: MapKey::from("k2"),
        entries: BTreeMap::from([
            (MapKey::from("k1"), ProofValue::Scalar(Scalar::Int32(1))),
            (MapKey::from("k3"), ProofValue::Scalar(Scalar::Int32(3))),
        ]),
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::field(4),
            sibling_fields: BTreeMap::from([
                (1, ProofValue::Scalar(Scalar::Uint32(10))),
                (
                    2,
                    ProofValue::Stub {
                        kind: FieldKindTag::BytesTree,
                        digest: big_digest,
                    },
                ),
                (
                    3,
                    ProofValue::Stub {
                        kind: FieldKindTag::StringTree,
                        digest: big_str_digest,
                    },
                ),
            ]),
            collection_siblings: CollectionSiblings::None,
            unknown: Vec::new(),
        }],
    };
    assert!(verify_map_field_absence(old_root, &abs_entry, &cfg));

    let abs_field = MapFieldAbsenceProof::FieldAbsent {
        parent_path: FieldPath::fields(&[]),
        field_number: 5,
        sibling_fields: BTreeMap::from([
            (1, ProofValue::Scalar(Scalar::Uint32(10))),
            (
                2,
                ProofValue::Stub {
                    kind: FieldKindTag::BytesTree,
                    digest: big_digest,
                },
            ),
            (
                3,
                ProofValue::Stub {
                    kind: FieldKindTag::StringTree,
                    digest: big_str_digest,
                },
            ),
            (
                4,
                ProofValue::Map(BTreeMap::from([
                    (MapKey::from("k1"), ProofValue::Scalar(Scalar::Int32(1))),
                    (MapKey::from("k3"), ProofValue::Scalar(Scalar::Int32(3))),
                ])),
            ),
        ]),
        unknown: Vec::new(),
        parent_steps: Vec::new(),
    };
    assert!(verify_map_field_absence(old_root, &abs_field, &cfg));

    // 3. Single-path UpdateWitness: Set, Insert, Remove.
    let w_set = UpdateWitness {
        path: FieldPath::fields(&[1]),
        op: WitnessOp::Set {
            old: Some(ProofValue::Scalar(Scalar::Uint32(10))),
            new: ProofValue::Scalar(Scalar::Uint32(20)),
        },
        steps: proof.steps.clone(),
    };
    let after_set = verify_and_update_root_sha256(old_root, &w_set, &cfg).unwrap();
    let expected_after_set_node = OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([
            (1, OwnedValue::Scalar(Scalar::Uint32(20))),
            (2, OwnedValue::Bytes(big_bytes.clone())),
            (3, OwnedValue::String(big_str.clone())),
            (
                4,
                OwnedValue::Map(BTreeMap::from([
                    (MapKey::from("k1"), OwnedValue::Scalar(Scalar::Int32(1))),
                    (MapKey::from("k3"), OwnedValue::Scalar(Scalar::Int32(3))),
                ])),
            ),
        ]),
        unknown: Vec::new(),
    };
    assert_eq!(
        after_set,
        TreeHash::sha256(
            hash_node::<Sha256Hasher>(&expected_after_set_node, &cfg, RedactionMode::None).unwrap()
        )
    );

    // Insert new map key "k2" -> 2
    let w_insert = UpdateWitness {
        path: FieldPath::new(vec![PathStep::key(4, "k2")]),
        op: WitnessOp::Insert {
            new: ProofValue::Scalar(Scalar::Int32(2)),
        },
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::key(4, "k2"),
            sibling_fields: BTreeMap::from([
                (1, ProofValue::Scalar(Scalar::Uint32(10))),
                (
                    2,
                    ProofValue::Stub {
                        kind: FieldKindTag::BytesTree,
                        digest: big_digest,
                    },
                ),
                (
                    3,
                    ProofValue::Stub {
                        kind: FieldKindTag::StringTree,
                        digest: big_str_digest,
                    },
                ),
            ]),
            collection_siblings: CollectionSiblings::Map {
                entries: BTreeMap::from([
                    (MapKey::from("k1"), ProofValue::Scalar(Scalar::Int32(1))),
                    (MapKey::from("k3"), ProofValue::Scalar(Scalar::Int32(3))),
                ]),
            },
            unknown: Vec::new(),
        }],
    };
    let after_insert = verify_and_update_root_sha256(old_root, &w_insert, &cfg).unwrap();
    assert_ne!(after_insert, old_root);

    // Remove existing field 1
    let w_remove = UpdateWitness {
        path: FieldPath::fields(&[1]),
        op: WitnessOp::Remove {
            old: ProofValue::Scalar(Scalar::Uint32(10)),
        },
        steps: proof.steps,
    };
    let after_remove = verify_and_update_root_sha256(old_root, &w_remove, &cfg).unwrap();
    assert_ne!(after_remove, old_root);

    // Wrong old root fails witness check.
    assert_eq!(
        verify_and_update_root_sha256(TreeHash::ZERO, &w_set, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    // 4. Batched WitnessNode update (edit field 1 AND insert map key "k2" simultaneously).
    let batch = WitnessNode {
        kind: NodeKind::Message,
        untouched_fields: BTreeMap::from([
            (
                2,
                ProofValue::Stub {
                    kind: FieldKindTag::BytesTree,
                    digest: big_digest,
                },
            ),
            (
                3,
                ProofValue::Stub {
                    kind: FieldKindTag::StringTree,
                    digest: big_str_digest,
                },
            ),
        ]),
        edited_fields: BTreeMap::from([
            (
                1,
                WitnessFieldEdit::Leaf {
                    old: Some(ProofValue::Scalar(Scalar::Uint32(10))),
                    new: Some(ProofValue::Scalar(Scalar::Uint32(99))),
                },
            ),
            (
                4,
                WitnessFieldEdit::Map {
                    untouched: BTreeMap::from([
                        (MapKey::from("k1"), ProofValue::Scalar(Scalar::Int32(1))),
                        (MapKey::from("k3"), ProofValue::Scalar(Scalar::Int32(3))),
                    ]),
                    edits: BTreeMap::from([(
                        MapKey::from("k2"),
                        WitnessMapEdit::Insert {
                            new: ProofValue::Scalar(Scalar::Int32(2)),
                        },
                    )]),
                },
            ),
        ]),
        unknown: Vec::new(),
    };
    let after_batch = verify_and_update_batch_sha256(old_root, &batch, &cfg).unwrap();
    let expected_batch_node = OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([
            (1, OwnedValue::Scalar(Scalar::Uint32(99))),
            (2, OwnedValue::Bytes(big_bytes)),
            (3, OwnedValue::String(big_str)),
            (
                4,
                OwnedValue::Map(BTreeMap::from([
                    (MapKey::from("k1"), OwnedValue::Scalar(Scalar::Int32(1))),
                    (MapKey::from("k2"), OwnedValue::Scalar(Scalar::Int32(2))),
                    (MapKey::from("k3"), OwnedValue::Scalar(Scalar::Int32(3))),
                ])),
            ),
        ]),
        unknown: Vec::new(),
    };
    assert_eq!(
        after_batch,
        TreeHash::sha256(
            hash_node::<Sha256Hasher>(&expected_batch_node, &cfg, RedactionMode::None).unwrap()
        )
    );

    // Unused WitnessElementEdit check in scope
    let _elem_edit: WitnessElementEdit<TreeHash> = WitnessElementEdit::Replace {
        index: 0,
        old: ProofValue::Scalar(Scalar::Int32(1)),
        new: ProofValue::Scalar(Scalar::Int32(2)),
    };
    let _ = verify_and_update_batch::<Sha256Hasher>;
    let _ = verify_keyed_map_inclusion;
    let _ = verify_keyed_map_absence;
    let _ = verify_and_update_keyed_map_sha256;
    let _ = KeyedMapInclusionProof::<TreeHash> {
        key: MapKey::from("a"),
        value: ProofValue::Scalar(Scalar::Bool(true)),
        sibling_entries: BTreeMap::new(),
        steps: vec![KeyedMapStep {
            nibble: 0,
            sibling_slots: BTreeMap::new(),
        }],
        len: 1,
        inner_root: TreeHash::ZERO,
    };
    let _ = KeyedMapAbsenceProof::<TreeHash>::Empty;
    let _ = KeyedMapUpdateWitness::<TreeHash> {
        key: MapKey::from("a"),
        old_value: None,
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps: Vec::new(),
        old_len: 0,
        old_inner_root: None,
        sibling_proof: None,
    };
    let _ = keyed_map_radix::<Sha256Hasher>(&MapKey::from("a"));
    let _ = MapKeyRef::Bool(true);
}

#[test]
fn negative_vectors_reject_non_minimal_varint_descending_invalid_tags_and_trailing_bytes() {
    // Non-minimal varint [0x81, 0x00] for field count 1.
    let non_minimal = [0x81, 0x00, 0x01, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(
            NodeKind::Message,
            RedactionMode::None,
            &non_minimal,
            Some(64)
        ),
        Err(RuleError::NonCanonicalVarint)
    );

    // Field number 0.
    let field_zero = [0x01, 0x00, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(
            NodeKind::Message,
            RedactionMode::None,
            &field_zero,
            Some(64)
        ),
        Err(RuleError::InvalidFieldNumber(0))
    );

    // Duplicate field number (1, 1).
    let dup_field = [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &dup_field, Some(64)),
        Err(RuleError::NonAscendingFieldNumber { prev: 1, got: 1 })
    );

    // Descending field number (2, 1).
    let desc_field = [0x02, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(
            NodeKind::Message,
            RedactionMode::None,
            &desc_field,
            Some(64)
        ),
        Err(RuleError::NonAscendingFieldNumber { prev: 2, got: 1 })
    );

    // Invalid bool byte 2.
    let bad_bool = [0x01, 0x01, FieldKindTag::Bool as u8, 0x02, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &bad_bool, Some(64)),
        Err(RuleError::InvalidBoolByte(2))
    );

    // Invalid UTF-8 in StringInline.
    let bad_utf8 = [
        0x01,
        0x01,
        FieldKindTag::StringInline as u8,
        0x02,
        0xff,
        0xfe,
        0x00,
    ];
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &bad_utf8, Some(64)),
        Err(RuleError::InvalidUtf8)
    );

    // Heterogeneous map keys (Bool followed by Int).
    let mut hetero_map = vec![0x01, 0x01, FieldKindTag::Map as u8, 0x02];
    hetero_map.extend_from_slice(&[0x01, 0x00, 0x01, 0x01]);
    hetero_map.push(0x02);
    hetero_map.extend_from_slice(&1i64.to_le_bytes());
    hetero_map.extend_from_slice(&[0x01, 0x01, 0x00]);
    assert_eq!(
        decode_node_body(
            NodeKind::Message,
            RedactionMode::None,
            &hetero_map,
            Some(64)
        ),
        Err(RuleError::NonUniformMapKeyType)
    );

    // Trailing bytes.
    let trailing = [0x00, 0x00, 0x99];
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &trailing, Some(64)),
        Err(RuleError::TrailingBytes)
    );

    // Invalid magic.
    assert_eq!(
        decode_node_block(b"PAB2\x00\x00", Some(64)),
        Err(RuleError::InvalidMagic)
    );
}

fn nibble_of(key: &MapKey, depth: usize) -> u8 {
    let rk = keyed_map_radix::<Sha256Hasher>(key);
    let b = rk[depth / 2];
    if depth.is_multiple_of(2) {
        b >> 4
    } else {
        b & 0x0f
    }
}

#[test]
fn keyed_map_update_witness_collapses_2_to_1_and_3_to_2_colliding_prefix_removals() {
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();

    // 2 -> 1 collapse at root
    let k1 = MapKey::Int(1);
    let k2 = MapKey::Int(2);
    let v1 = ProofValue::Scalar(Scalar::Int64(10));
    let v2 = ProofValue::Scalar(Scalar::Int64(20));

    let leaf1 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k1.clone(),
                OwnedValue::Scalar(Scalar::Int64(10)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let leaf2 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k2.clone(),
                OwnedValue::Scalar(Scalar::Int64(20)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let h_leaf1 = hash_node::<Sha256Hasher>(&leaf1, &cfg, RedactionMode::None).unwrap();
    let h_leaf2 = hash_node::<Sha256Hasher>(&leaf2, &cfg, RedactionMode::None).unwrap();

    let n1 = nibble_of(&k1, 0);
    let n2 = nibble_of(&k2, 0);
    assert_ne!(n1, n2);
    let internal2 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n1) + 2, OwnedValue::MessageDigest(h_leaf1)),
            (u32::from(n2) + 2, OwnedValue::MessageDigest(h_leaf2)),
        ]),
        unknown: Vec::new(),
    };
    let old_inner2 =
        TreeHash::sha256(hash_node::<Sha256Hasher>(&internal2, &cfg, RedactionMode::None).unwrap());
    let old_root2 = hash_collection_root(2, Some(old_inner2)).unwrap();
    let expected_root1 = hash_collection_root(1, Some(TreeHash::sha256(h_leaf1))).unwrap();

    let w_2_to_1 = KeyedMapUpdateWitness {
        key: k2.clone(),
        old_value: Some(v2.clone()),
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps: vec![KeyedMapStep {
            nibble: n2,
            sibling_slots: BTreeMap::from([(
                u32::from(n1) + 2,
                ProofValue::MessageDigest(TreeHash::sha256(h_leaf1)),
            )]),
        }],
        old_len: 2,
        old_inner_root: Some(old_inner2),
        sibling_proof: Some(KeyedMapSiblingProof::SingleLeaf(BTreeMap::from([(
            k1.clone(),
            v1.clone(),
        )]))),
    };
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root2, &w_2_to_1, &cfg).unwrap(),
        expected_root1
    );

    // Missing or tampered sibling_proof must be rejected.
    let mut w_missing_sib = w_2_to_1.clone();
    w_missing_sib.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root2, &w_missing_sib, &cfg),
        Err(RuleError::WitnessMismatch)
    );
    let mut w_tampered_sib = w_2_to_1;
    w_tampered_sib.sibling_proof = Some(KeyedMapSiblingProof::SingleLeaf(BTreeMap::from([(
        k1.clone(),
        ProofValue::Scalar(Scalar::Int64(999)),
    )])));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root2, &w_tampered_sib, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    // 3 -> 2 colliding-prefix collapse (ka and kb share depth-0 nibble, kc differs at depth-0).
    let ka = MapKey::Int(0);
    let n0_a = nibble_of(&ka, 0);
    let n1_a = nibble_of(&ka, 1);
    let mut i = 1i64;
    let kb = loop {
        let cand = MapKey::Int(i);
        if nibble_of(&cand, 0) == n0_a && nibble_of(&cand, 1) != n1_a {
            break cand;
        }
        i += 1;
    };
    let kc = loop {
        let cand = MapKey::Int(i);
        if nibble_of(&cand, 0) != n0_a {
            break cand;
        }
        i += 1;
    };
    let n1_b = nibble_of(&kb, 1);
    let n0_c = nibble_of(&kc, 0);

    let leaf_a = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                ka.clone(),
                OwnedValue::Scalar(Scalar::Int64(100)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let leaf_b = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                kb.clone(),
                OwnedValue::Scalar(Scalar::Int64(200)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let leaf_c = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                kc.clone(),
                OwnedValue::Scalar(Scalar::Int64(300)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let ha = hash_node::<Sha256Hasher>(&leaf_a, &cfg, RedactionMode::None).unwrap();
    let hb = hash_node::<Sha256Hasher>(&leaf_b, &cfg, RedactionMode::None).unwrap();
    let hc = hash_node::<Sha256Hasher>(&leaf_c, &cfg, RedactionMode::None).unwrap();

    let sub_ab = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n1_a) + 2, OwnedValue::MessageDigest(ha)),
            (u32::from(n1_b) + 2, OwnedValue::MessageDigest(hb)),
        ]),
        unknown: Vec::new(),
    };
    let h_ab = hash_node::<Sha256Hasher>(&sub_ab, &cfg, RedactionMode::None).unwrap();
    let root3_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_a) + 2, OwnedValue::MessageDigest(h_ab)),
            (u32::from(n0_c) + 2, OwnedValue::MessageDigest(hc)),
        ]),
        unknown: Vec::new(),
    };
    let old_inner3 = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&root3_node, &cfg, RedactionMode::None).unwrap(),
    );
    let old_root3 = hash_collection_root(3, Some(old_inner3)).unwrap();

    let root2_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_a) + 2, OwnedValue::MessageDigest(ha)),
            (u32::from(n0_c) + 2, OwnedValue::MessageDigest(hc)),
        ]),
        unknown: Vec::new(),
    };
    let expected_inner2 = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&root2_node, &cfg, RedactionMode::None).unwrap(),
    );
    let expected_root2 = hash_collection_root(2, Some(expected_inner2)).unwrap();

    let w_3_to_2 = KeyedMapUpdateWitness {
        key: kb.clone(),
        old_value: Some(ProofValue::Scalar(Scalar::Int64(200))),
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps: vec![
            KeyedMapStep {
                nibble: n0_a,
                sibling_slots: BTreeMap::from([(
                    u32::from(n0_c) + 2,
                    ProofValue::MessageDigest(TreeHash::sha256(hc)),
                )]),
            },
            KeyedMapStep {
                nibble: n1_b,
                sibling_slots: BTreeMap::from([(
                    u32::from(n1_a) + 2,
                    ProofValue::MessageDigest(TreeHash::sha256(ha)),
                )]),
            },
        ],
        old_len: 3,
        old_inner_root: Some(old_inner3),
        sibling_proof: Some(KeyedMapSiblingProof::SingleLeaf(BTreeMap::from([(
            ka.clone(),
            ProofValue::Scalar(Scalar::Int64(100)),
        )]))),
    };
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2, &cfg).unwrap(),
        expected_root2
    );

    // 3 -> 2 forgery regressions: None, forged 1-slot/0-slot InternalSlots over SingleLeaf
    // (rejected via digest mismatch against sib_slot_val due to Bucket field/kind domain
    // separation), wrong hash, and MultiLeaf at depth < 64 MUST all be rejected.
    let mut w_3_to_2_none = w_3_to_2.clone();
    w_3_to_2_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_none, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    // Legitimate 1-slot InternalSlots is permitted in general, so forging a 1-slot InternalSlots
    // over a SingleLeaf old root MUST still fail via the digest check against sib_slot_val.
    let mut w_3_to_2_fake_internal_one = w_3_to_2.clone();
    w_3_to_2_fake_internal_one.sibling_proof = Some(KeyedMapSiblingProof::InternalSlots(
        BTreeMap::from([(2, TreeHash::sha256(ha))]),
    ));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_fake_internal_one, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    let mut w_3_to_2_fake_internal_empty = w_3_to_2.clone();
    w_3_to_2_fake_internal_empty.sibling_proof =
        Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::new()));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_fake_internal_empty, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    let mut w_3_to_2_fake_internal_bad_hash = w_3_to_2.clone();
    w_3_to_2_fake_internal_bad_hash.sibling_proof =
        Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([
            (2, TreeHash::sha256(ha)),
            (3, TreeHash::sha256(hb)),
        ])));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_fake_internal_bad_hash, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    let mut w_3_to_2_fake_multi = w_3_to_2;
    w_3_to_2_fake_multi.sibling_proof = Some(KeyedMapSiblingProof::MultiLeaf(BTreeMap::from([
        (ka.clone(), ProofValue::Scalar(Scalar::Int64(100))),
        (kc.clone(), ProofValue::Scalar(Scalar::Int64(300))),
    ])));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_fake_multi, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    // 3 -> 2 removing kc where remaining sibling at n0_a IS an Internal 2-entry bucket:
    // stays uncollapsed via InternalSlots, rejects None / invalid slot / wrong hash.
    let uncollapsed_root2_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(u32::from(n0_a) + 2, OwnedValue::MessageDigest(h_ab))]),
        unknown: Vec::new(),
    };
    let expected_uncollapsed_inner2 = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&uncollapsed_root2_node, &cfg, RedactionMode::None).unwrap(),
    );
    let expected_uncollapsed_root2 =
        hash_collection_root(2, Some(expected_uncollapsed_inner2)).unwrap();

    let w_3_to_2_internal_sib = KeyedMapUpdateWitness {
        key: kc,
        old_value: Some(ProofValue::Scalar(Scalar::Int64(300))),
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps: vec![KeyedMapStep {
            nibble: n0_c,
            sibling_slots: BTreeMap::from([(
                u32::from(n0_a) + 2,
                ProofValue::MessageDigest(TreeHash::sha256(h_ab)),
            )]),
        }],
        old_len: 3,
        old_inner_root: Some(old_inner3),
        sibling_proof: Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([
            (u32::from(n1_a) + 2, TreeHash::sha256(ha)),
            (u32::from(n1_b) + 2, TreeHash::sha256(hb)),
        ]))),
    };
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2_internal_sib, &cfg).unwrap(),
        expected_uncollapsed_root2
    );

    let mut w_internal_none = w_3_to_2_internal_sib.clone();
    w_internal_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_internal_none, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    let mut w_internal_bad_slot = w_3_to_2_internal_sib;
    w_internal_bad_slot.sibling_proof =
        Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([
            (1, TreeHash::sha256(ha)),
            (18, TreeHash::sha256(hb)),
        ])));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_internal_bad_slot, &cfg),
        Err(RuleError::WitnessMismatch)
    );
}

#[test]
fn keyed_map_update_witness_accepts_legitimate_1_slot_internal_slots_sibling() {
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();
    let nibble_of = |k: &MapKey, depth: usize| -> u8 {
        let rk = keyed_map_radix::<Sha256Hasher>(k);
        let b = rk[depth / 2];
        if depth.is_multiple_of(2) {
            b >> 4
        } else {
            b & 0x0f
        }
    };

    // k1 and k2 share radix nibbles 0 and 1 (diverging at nibble 2); k3 diverges at nibble 0.
    let k1 = MapKey::Int(0);
    let n0_1 = nibble_of(&k1, 0);
    let n1_1 = nibble_of(&k1, 1);
    let n2_1 = nibble_of(&k1, 2);
    let mut i = 1i64;
    let k2 = loop {
        let cand = MapKey::Int(i);
        if nibble_of(&cand, 0) == n0_1 && nibble_of(&cand, 1) == n1_1 && nibble_of(&cand, 2) != n2_1
        {
            break cand;
        }
        i += 1;
    };
    let k3 = loop {
        let cand = MapKey::Int(i);
        if nibble_of(&cand, 0) != n0_1 {
            break cand;
        }
        i += 1;
    };
    let n2_2 = nibble_of(&k2, 2);
    let n0_3 = nibble_of(&k3, 0);

    let leaf1 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k1.clone(),
                OwnedValue::Scalar(Scalar::Int64(10)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let leaf2 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k2.clone(),
                OwnedValue::Scalar(Scalar::Int64(20)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let leaf3 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k3.clone(),
                OwnedValue::Scalar(Scalar::Int64(30)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let h1 = hash_node::<Sha256Hasher>(&leaf1, &cfg, RedactionMode::None).unwrap();
    let h2 = hash_node::<Sha256Hasher>(&leaf2, &cfg, RedactionMode::None).unwrap();
    let h3 = hash_node::<Sha256Hasher>(&leaf3, &cfg, RedactionMode::None).unwrap();

    // Depth-2 internal bucket holding {k1, k2}, wrapped in a 1-slot depth-1 internal bucket.
    let sub_depth2 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n2_1) + 2, OwnedValue::MessageDigest(h1)),
            (u32::from(n2_2) + 2, OwnedValue::MessageDigest(h2)),
        ]),
        unknown: Vec::new(),
    };
    let h_depth2 = hash_node::<Sha256Hasher>(&sub_depth2, &cfg, RedactionMode::None).unwrap();
    let sub_depth1 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(u32::from(n1_1) + 2, OwnedValue::MessageDigest(h_depth2))]),
        unknown: Vec::new(),
    };
    let h_depth1 = hash_node::<Sha256Hasher>(&sub_depth1, &cfg, RedactionMode::None).unwrap();

    let root3_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_1) + 2, OwnedValue::MessageDigest(h_depth1)),
            (u32::from(n0_3) + 2, OwnedValue::MessageDigest(h3)),
        ]),
        unknown: Vec::new(),
    };
    let old_inner3 = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&root3_node, &cfg, RedactionMode::None).unwrap(),
    );
    let old_root3 = hash_collection_root(3, Some(old_inner3)).unwrap();

    let expected_root2_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(u32::from(n0_1) + 2, OwnedValue::MessageDigest(h_depth1))]),
        unknown: Vec::new(),
    };
    let expected_inner2 = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&expected_root2_node, &cfg, RedactionMode::None).unwrap(),
    );
    let expected_root2 = hash_collection_root(2, Some(expected_inner2)).unwrap();

    let w_3_to_2 = KeyedMapUpdateWitness {
        key: k3,
        old_value: Some(ProofValue::Scalar(Scalar::Int64(30))),
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps: vec![KeyedMapStep {
            nibble: n0_3,
            sibling_slots: BTreeMap::from([(
                u32::from(n0_1) + 2,
                ProofValue::MessageDigest(TreeHash::sha256(h_depth1)),
            )]),
        }],
        old_len: 3,
        old_inner_root: Some(old_inner3),
        sibling_proof: Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([(
            u32::from(n1_1) + 2,
            TreeHash::sha256(h_depth2),
        )]))),
    };
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_3_to_2, &cfg).unwrap(),
        expected_root2
    );

    // Negative: empty InternalSlots MUST still be rejected.
    let mut w_empty = w_3_to_2.clone();
    w_empty.sibling_proof = Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::new()));
    assert_eq!(
        verify_and_update_keyed_map_sha256(old_root3, &w_empty, &cfg),
        Err(RuleError::WitnessMismatch)
    );

    // Negative: 1-slot InternalSlots forged over a SingleLeaf old root MUST still be rejected.
    let root3_single_leaf_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_1) + 2, OwnedValue::MessageDigest(h1)),
            (u32::from(n0_3) + 2, OwnedValue::MessageDigest(h3)),
        ]),
        unknown: Vec::new(),
    };
    let single_leaf_inner = TreeHash::sha256(
        hash_node::<Sha256Hasher>(&root3_single_leaf_node, &cfg, RedactionMode::None).unwrap(),
    );
    let single_leaf_root = hash_collection_root(3, Some(single_leaf_inner)).unwrap();
    let mut w_forged_over_single = w_3_to_2;
    w_forged_over_single.old_inner_root = Some(single_leaf_inner);
    w_forged_over_single.steps[0].sibling_slots = BTreeMap::from([(
        u32::from(n0_1) + 2,
        ProofValue::MessageDigest(TreeHash::sha256(h1)),
    )]);
    assert_eq!(
        verify_and_update_keyed_map_sha256(single_leaf_root, &w_forged_over_single, &cfg),
        Err(RuleError::WitnessMismatch)
    );
}

#[derive(Debug, Clone)]
struct CollidingRadixHasher {
    inner: sha2::Sha256,
    prefix: [u8; 20],
    prefix_len: usize,
}

impl RuleHasher for CollidingRadixHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;

    fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
            prefix: [0u8; 20],
            prefix_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        let need = 20usize.saturating_sub(self.prefix_len);
        let take = data.len().min(need);
        self.prefix[self.prefix_len..self.prefix_len + take].copy_from_slice(&data[..take]);
        self.prefix_len += take;
    }

    fn finalize(self) -> [u8; 32] {
        // Make Int(10) and Int(20) collide on all 64 radix nibbles (`0x11..11`), while Int(30)
        // diverges at nibble 63 (`0x11..12`), forcing a depth-64 MultiLeaf sibling!
        if self.prefix_len >= 18 && &self.prefix[..18] == b"protoarc:v3:mapkey" {
            let mut out = [0x11u8; 32];
            if self.prefix_len >= 20 && self.prefix[19] == 30 {
                out[31] = 0x12;
            }
            return out;
        }
        self.inner.finalize().into()
    }
}

#[test]
fn keyed_map_update_witness_depth64_multi_leaf_sibling_stays_uncollapsed() {
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();
    let k1 = MapKey::Int(10);
    let k2 = MapKey::Int(20);
    let k3 = MapKey::Int(30);

    let multi_leaf = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([
                (k1.clone(), OwnedValue::Scalar(Scalar::Int64(10))),
                (k2.clone(), OwnedValue::Scalar(Scalar::Int64(20))),
            ])),
        )]),
        unknown: Vec::new(),
    };
    let single_leaf = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Map(BTreeMap::from([(
                k3.clone(),
                OwnedValue::Scalar(Scalar::Int64(30)),
            )])),
        )]),
        unknown: Vec::new(),
    };
    let h_multi =
        hash_node::<CollidingRadixHasher>(&multi_leaf, &cfg, RedactionMode::None).unwrap();
    let h_single =
        hash_node::<CollidingRadixHasher>(&single_leaf, &cfg, RedactionMode::None).unwrap();

    // Depth 63 (64th nibble): sibling at nibble 1 (`slot 3`), target k3 at nibble 2 (`slot 4`).
    let depth63_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (3, OwnedValue::MessageDigest(h_multi)),
            (4, OwnedValue::MessageDigest(h_single)),
        ]),
        unknown: Vec::new(),
    };
    let mut cur =
        hash_node::<CollidingRadixHasher>(&depth63_node, &cfg, RedactionMode::None).unwrap();
    let mut steps = Vec::with_capacity(64);
    for _ in 0..63 {
        steps.push(KeyedMapStep {
            nibble: 1,
            sibling_slots: BTreeMap::new(),
        });
    }
    steps.push(KeyedMapStep {
        nibble: 2,
        sibling_slots: BTreeMap::from([(3, ProofValue::MessageDigest(h_multi))]),
    });
    for _ in 0..63 {
        let parent = OwnedNode {
            kind: NodeKind::Bucket,
            fields: BTreeMap::from([(3, OwnedValue::MessageDigest(cur))]),
            unknown: Vec::new(),
        };
        cur = hash_node::<CollidingRadixHasher>(&parent, &cfg, RedactionMode::None).unwrap();
    }
    let old_root = hash_collection_root_with::<CollidingRadixHasher>(3, Some(cur)).unwrap();

    // Expected new root keeps depth-63 bucket uncollapsed (`{3: h_multi}`) and walks 63 levels up.
    let mut new_cur = hash_node::<CollidingRadixHasher>(
        &OwnedNode {
            kind: NodeKind::Bucket,
            fields: BTreeMap::from([(3, OwnedValue::MessageDigest(h_multi))]),
            unknown: Vec::new(),
        },
        &cfg,
        RedactionMode::None,
    )
    .unwrap();
    for _ in 0..63 {
        let parent = OwnedNode {
            kind: NodeKind::Bucket,
            fields: BTreeMap::from([(3, OwnedValue::MessageDigest(new_cur))]),
            unknown: Vec::new(),
        };
        new_cur = hash_node::<CollidingRadixHasher>(&parent, &cfg, RedactionMode::None).unwrap();
    }
    let expected_new_root =
        hash_collection_root_with::<CollidingRadixHasher>(2, Some(new_cur)).unwrap();

    let w = KeyedMapUpdateWitness {
        key: k3,
        old_value: Some(ProofValue::Scalar(Scalar::Int64(30))),
        new_value: None,
        sibling_entries: BTreeMap::new(),
        steps,
        old_len: 3,
        old_inner_root: Some(cur),
        sibling_proof: Some(KeyedMapSiblingProof::MultiLeaf(BTreeMap::from([
            (k1, ProofValue::Scalar(Scalar::Int64(10))),
            (k2, ProofValue::Scalar(Scalar::Int64(20))),
        ]))),
    };
    assert_eq!(
        verify_and_update_keyed_map::<CollidingRadixHasher>(old_root, &w, &cfg).unwrap(),
        expected_new_root
    );

    let mut w_none = w.clone();
    w_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map::<CollidingRadixHasher>(old_root, &w_none, &cfg),
        Err(RuleError::WitnessMismatch)
    );
}

#[derive(Clone)]
struct TreeHashTestHasher<H>(H);

impl<H: RuleHasher<Digest = [u8; 32]>> RuleHasher for TreeHashTestHasher<H> {
    type Digest = TreeHash;
    const ALGORITHM_ID: AlgorithmId = H::ALGORITHM_ID;

    fn new() -> Self {
        Self(H::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> TreeHash {
        TreeHash::with_algorithm_id(H::ALGORITHM_ID, self.0.finalize())
    }
}

#[derive(Clone)]
enum ThVal {
    Scalar(Scalar),
    BytesDigest(TreeHash),
    StringDigest(TreeHash),
    MessageDigest(TreeHash),
    MessageNode(ThNode),
    Repeated(Vec<ThVal>),
    Map(BTreeMap<MapKey, ThVal>),
}

#[derive(Clone)]
struct ThNode {
    kind: NodeKind,
    fields: BTreeMap<u32, ThVal>,
}

struct ThRepeated<'a>(&'a [ThVal]);
struct ThMap<'a>(&'a BTreeMap<MapKey, ThVal>);

impl NodeView<TreeHash> for ThNode {
    fn kind(&self) -> NodeKind {
        self.kind
    }
    fn field_count(&self) -> usize {
        self.fields.len()
    }
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&n, v) in &self.fields {
            match v {
                ThVal::Scalar(s) => visitor.visit_scalar(n, *s)?,
                ThVal::BytesDigest(d) => visitor.visit_bytes_digest(n, *d)?,
                ThVal::StringDigest(d) => visitor.visit_string_digest(n, *d)?,
                ThVal::MessageDigest(d) => visitor.visit_message_digest(n, *d)?,
                ThVal::MessageNode(child) => visitor.visit_message_node(n, child)?,
                ThVal::Repeated(items) => visitor.visit_repeated(n, &ThRepeated(items))?,
                ThVal::Map(entries) => visitor.visit_map(n, &ThMap(entries))?,
            }
        }
        Ok(())
    }
    fn unknown_count(&self) -> usize {
        0
    }
    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

impl RepeatedView<TreeHash> for ThRepeated<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for v in self.0 {
            match v {
                ThVal::Scalar(s) => visitor.visit_scalar(*s)?,
                ThVal::BytesDigest(d) => visitor.visit_bytes_digest(*d)?,
                ThVal::StringDigest(d) => visitor.visit_string_digest(*d)?,
                ThVal::MessageDigest(d) => visitor.visit_message_digest(*d)?,
                ThVal::MessageNode(child) => visitor.visit_message_node(child)?,
                ThVal::Repeated(_) | ThVal::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

impl MapView<TreeHash> for ThMap<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (k, v) in self.0 {
            visitor.begin_entry(k.as_ref())?;
            match v {
                ThVal::Scalar(s) => visitor.visit_scalar(*s)?,
                ThVal::BytesDigest(d) => visitor.visit_bytes_digest(*d)?,
                ThVal::StringDigest(d) => visitor.visit_string_digest(*d)?,
                ThVal::MessageDigest(d) => visitor.visit_message_digest(*d)?,
                ThVal::MessageNode(child) => visitor.visit_message_node(child)?,
                ThVal::Repeated(_) | ThVal::Map(_) => {
                    return Err(RuleError::NestedCollection.into());
                }
            }
        }
        Ok(())
    }
}

#[test]
fn t2_f02_05_rejects_mismatched_child_tree_hash_algorithm_and_accepts_matching() {
    use protoarc_rule::{HasherAlg, encode_node_block_with};

    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let sha = Sha256Alg::new();
    let alt = RuleHasherAlg::<AltTestHasher>::new();
    let alg2 = AlgorithmId::from_u8(255).unwrap();

    let h_sha = TreeHash::sha256([0x11; 32]);
    let h_alt = TreeHash::with_algorithm_id(alg2, [0x22; 32]);

    let make_cases = |digest: TreeHash| -> Vec<ThNode> {
        let mut cases = Vec::new();
        // Singular Message / BytesTree / StringTree
        for val in [
            ThVal::MessageDigest(digest),
            ThVal::BytesDigest(digest),
            ThVal::StringDigest(digest),
        ] {
            cases.push(ThNode {
                kind: NodeKind::Message,
                fields: BTreeMap::from([(1, val)]),
            });
        }
        // Repeated element
        for val in [
            ThVal::MessageDigest(digest),
            ThVal::BytesDigest(digest),
            ThVal::StringDigest(digest),
        ] {
            cases.push(ThNode {
                kind: NodeKind::Message,
                fields: BTreeMap::from([(
                    1,
                    ThVal::Repeated(vec![ThVal::Scalar(Scalar::Int32(1)), val]),
                )]),
            });
        }
        // Map value
        for val in [
            ThVal::MessageDigest(digest),
            ThVal::BytesDigest(digest),
            ThVal::StringDigest(digest),
        ] {
            cases.push(ThNode {
                kind: NodeKind::Message,
                fields: BTreeMap::from([(
                    1,
                    ThVal::Map(BTreeMap::from([
                        (MapKey::from("a"), ThVal::Scalar(Scalar::Int32(1))),
                        (MapKey::from("b"), val),
                    ])),
                )]),
            });
        }
        // Nested child node containing a mismatched digest
        cases.push(ThNode {
            kind: NodeKind::Message,
            fields: BTreeMap::from([(
                1,
                ThVal::MessageNode(ThNode {
                    kind: NodeKind::Message,
                    fields: BTreeMap::from([(2, ThVal::MessageDigest(digest))]),
                }),
            )]),
        });
        cases
    };

    // Active root = SHA-256 (1): h_alt (2) MUST be rejected; h_sha (1) MUST succeed.
    for node in make_cases(h_alt) {
        assert_eq!(
            hash_node::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg, RedactionMode::None),
            Err(RuleError::InvalidAlgorithmId(255))
        );
        let mut sink = VecSink::default();
        assert_eq!(
            write_node_body::<TreeHashTestHasher<Sha256Hasher>>(
                &node,
                &cfg,
                RedactionMode::None,
                &mut sink
            ),
            Err(RuleError::InvalidAlgorithmId(255))
        );
        assert_eq!(
            hash_node_dyn(&sha, &cfg, RedactionMode::None, &node),
            Err(RuleError::InvalidAlgorithmId(255))
        );
        assert_eq!(
            encode_node_block(&node, &cfg, RedactionMode::None),
            Err(RuleError::InvalidAlgorithmId(255))
        );
        assert_eq!(
            encode_node_block_with(&sha, &node, &cfg, RedactionMode::None),
            Err(RuleError::InvalidAlgorithmId(255))
        );
    }

    for node in make_cases(h_sha) {
        let h_static =
            hash_node::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg, RedactionMode::None)
                .unwrap();
        let h_dyn = hash_node_dyn(&sha, &cfg, RedactionMode::None, &node).unwrap();
        assert_eq!(h_static, h_dyn);
        let b1 = encode_node_block(&node, &cfg, RedactionMode::None).unwrap();
        let b2 = encode_node_block_with(&sha, &node, &cfg, RedactionMode::None).unwrap();
        assert_eq!(b1, b2);
        let mut sink = VecSink::default();
        write_node_body::<TreeHashTestHasher<Sha256Hasher>>(
            &node,
            &cfg,
            RedactionMode::None,
            &mut sink,
        )
        .unwrap();
        assert_eq!(&b1[4..], sink.0.as_slice());
    }

    // Active root = Alt (2): h_sha (1) MUST be rejected; h_alt (2) MUST succeed.
    for node in make_cases(h_sha) {
        assert_eq!(
            hash_node::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg, RedactionMode::None),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        let mut sink = VecSink::default();
        assert_eq!(
            write_node_body::<TreeHashTestHasher<AltTestHasher>>(
                &node,
                &cfg,
                RedactionMode::None,
                &mut sink
            ),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        assert_eq!(
            hash_node_dyn(&alt, &cfg, RedactionMode::None, &node),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        assert_eq!(
            encode_node_block_with(&alt, &node, &cfg, RedactionMode::None),
            Err(RuleError::InvalidAlgorithmId(1))
        );
    }

    for node in make_cases(h_alt) {
        let h_static =
            hash_node::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg, RedactionMode::None)
                .unwrap();
        let h_dyn = hash_node_dyn(&alt, &cfg, RedactionMode::None, &node).unwrap();
        assert_eq!(h_static, h_dyn);
        let block = encode_node_block_with(&alt, &node, &cfg, RedactionMode::None).unwrap();
        let mut sink = VecSink::default();
        write_node_body::<TreeHashTestHasher<AltTestHasher>>(
            &node,
            &cfg,
            RedactionMode::None,
            &mut sink,
        )
        .unwrap();
        assert_eq!(&block[4..], sink.0.as_slice());
    }

    // Collection root helpers must also reject mismatched inner TreeHash algorithms.
    assert_eq!(
        hash_collection_root(1, Some(h_alt)),
        Err(RuleError::InvalidAlgorithmId(255))
    );
    assert_eq!(
        alt.hash_collection_root(1, Some(h_sha)),
        Err(RuleError::InvalidAlgorithmId(1))
    );
    assert!(alt.hash_collection_root(1, Some(h_alt)).is_ok());

    // SHA-256 proof/witness wrappers reject non-SHA-256 TreeHash.
    let bad_proof = FieldProof {
        path: FieldPath::fields(&[1]),
        value: ProofValue::Scalar(Scalar::Int32(1)),
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::field(1),
            sibling_fields: BTreeMap::from([(2, ProofValue::MessageDigest(h_alt))]),
            collection_siblings: CollectionSiblings::None,
            unknown: Vec::new(),
        }],
    };
    assert!(!verify_proof(h_sha, &bad_proof, &cfg, RedactionMode::None));
    assert!(!verify_proof(
        h_alt,
        &FieldProof {
            path: FieldPath::fields(&[1]),
            value: ProofValue::Scalar(Scalar::Int32(1)),
            steps: vec![ProofStep {
                kind: NodeKind::Message,
                step: PathStep::field(1),
                sibling_fields: BTreeMap::new(),
                collection_siblings: CollectionSiblings::None,
                unknown: Vec::new(),
            }],
        },
        &cfg,
        RedactionMode::None
    ));
    let bad_witness = UpdateWitness {
        path: FieldPath::fields(&[1]),
        op: WitnessOp::Set {
            old: Some(ProofValue::MessageDigest(h_alt)),
            new: ProofValue::MessageDigest(h_sha),
        },
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::field(1),
            sibling_fields: BTreeMap::new(),
            collection_siblings: CollectionSiblings::None,
            unknown: Vec::new(),
        }],
    };
    assert_eq!(
        verify_and_update_root_sha256(h_sha, &bad_witness, &cfg),
        Err(RuleError::InvalidAlgorithmId(255))
    );
}

// ── Format v3 list collections ─────────────────────
//
// The hex below was first computed by an independent Python implementation of `SPEC.md`
// §4.3 (tags, chunking, grouping, root), which is not checked in. So that the vectors can be
// checked here, `spec_list` re-derives every pinned list digest from the SPEC preimages with
// `sha2` alone, sharing no code with this crate (no `CollectionShape`, no `ListBuilder`).

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn int32_list(n: i32) -> OwnedNode {
    OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Repeated(
                (0..n)
                    .map(|i| OwnedValue::Scalar(Scalar::Int32(i)))
                    .collect(),
            ),
        )]),
        unknown: Vec::new(),
    }
}

#[test]
fn spec_vector_v3_list_tags_name_the_threshold_and_chunk_size() {
    use protoarc_rule::{
        COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, TAG_LIST_CHUNK, TAG_LIST_NODE, TAG_LIST_ROOT,
    };
    assert_eq!(COLLECTION_THRESHOLD, 16);
    assert_eq!(COLLECTION_CHUNK_SIZE, 16);
    let root = core::str::from_utf8(TAG_LIST_ROOT).unwrap();
    assert_eq!(
        root,
        format!("protoarc:v3:list:t{COLLECTION_THRESHOLD}:c{COLLECTION_CHUNK_SIZE}")
    );
    let chunk = core::str::from_utf8(TAG_LIST_CHUNK).unwrap();
    assert_eq!(
        chunk,
        format!("protoarc:v3:list:chunk:c{COLLECTION_CHUNK_SIZE}")
    );
    assert_eq!(TAG_LIST_NODE, b"protoarc:v3:list:node");

    let spec = include_str!("../SPEC.md");
    for needle in [
        "protoarc:v3:list:t16:c16",
        "protoarc:v3:list:node",
        "protoarc:v3:list:chunk:c16",
        "`COLLECTION_THRESHOLD` = 16",
        "`COLLECTION_CHUNK_SIZE` = 16",
    ] {
        assert!(spec.contains(needle), "SPEC.md states {needle}");
    }
}

#[test]
fn spec_vector_v3_inline_list_at_the_threshold() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let node = int32_list(16);
    let block = encode_node_block(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&block),
        "5041334d01010e100200000000020100000002020000000203000000020400000002050000000206000000020700000002080000000209000000020a000000020b000000020c000000020d000000020e000000020f00000000"
    );
    let h = hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&h),
        "376207c0293a064754733dd920cad1a93e4b802fdae62617df451b27f76c6011"
    );
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(h),
            &block,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Ok(NodeKind::Message)
    );
}

#[test]
fn spec_vector_v3_collection_list_of_scalars() {
    use protoarc_rule::{LeafKind, collection_levels_dyn, encode_list_chunk_dyn};
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let node = int32_list(17);
    let block = encode_node_block(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&block),
        "5041334d0101101147e0eafde2bb632c294561ce053cf20519dec56f8807d0267aec41c86fb0dae900"
    );
    let h = hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&h),
        "c0cc8d9aaa260860fcfb6dab93e0abc2c31a829509b8012591051a0f2fc71fa4"
    );
    assert_eq!(
        hash_node_dyn(&Sha256Alg::new(), &cfg, RedactionMode::None, &node).unwrap(),
        TreeHash::sha256(h)
    );
    assert_eq!(
        decode_node_block(&block, Some(64)).unwrap().fields.get(&1),
        Some(&DecodedValue::Collection {
            len: 17,
            digest: unhex("47e0eafde2bb632c294561ce053cf20519dec56f8807d0267aec41c86fb0dae9")
                .try_into()
                .unwrap(),
        })
    );

    let OwnedValue::Repeated(items) = &node.fields[&1] else {
        unreachable!()
    };
    let alg = Sha256Alg::new();
    let levels =
        collection_levels_dyn(&alg, &cfg, RedactionMode::None, &OwnedRepeated(items)).unwrap();
    assert_eq!(levels.shape().kind, LeafKind::Values);
    assert_eq!(
        to_hex(levels.root().as_bytes()),
        "47e0eafde2bb632c294561ce053cf20519dec56f8807d0267aec41c86fb0dae9"
    );
    assert_eq!(
        to_hex(&protoarc_rule::encode_list_root_block(
            RedactionMode::None,
            LeafKind::Values,
            17,
            &levels.inner_root()
        )),
        "504133430211f9833f499a41af66c955317410d590ecacc4cfb82a656d82addc76dc75fbd3e4"
    );
    let (chunk_hash, chunk_block) = encode_list_chunk_dyn(
        &alg,
        &cfg,
        RedactionMode::None,
        &OwnedRepeated(&items[16..]),
    )
    .unwrap();
    assert_eq!(to_hex(&chunk_block), "50413353010210000000");
    assert_eq!(
        to_hex(chunk_hash.as_bytes()),
        "1aa12e0e0fab4629bab051d0790a03c145767115cea404542717a14eace91acb"
    );
    assert_eq!(levels.leaves()[1], chunk_hash);
}

#[test]
fn spec_vector_v3_collection_list_of_messages() {
    use protoarc_rule::{LeafKind, collection_levels_dyn};
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let node = OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([(
            1,
            OwnedValue::Repeated(
                (0..17u8)
                    .map(|i| OwnedValue::MessageDigest([i; 32]))
                    .collect(),
            ),
        )]),
        unknown: Vec::new(),
    };
    let block = encode_node_block(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&block),
        "5041334d01011011699af0dff19ca4a0faccb1869029560f1601131c6fd8971d7c43f912e38b843a00"
    );
    let h = hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap();
    assert_eq!(
        to_hex(&h),
        "fe05e3451d8ad6080dc529cb863916ecfd626425045d0c999a474630bb0c59a4"
    );
    let OwnedValue::Repeated(items) = &node.fields[&1] else {
        unreachable!()
    };
    let levels = collection_levels_dyn(
        &Sha256Alg::new(),
        &cfg,
        RedactionMode::None,
        &OwnedRepeated(items),
    )
    .unwrap();
    assert_eq!(levels.shape().kind, LeafKind::Message);
    // 17 leaves -> 5 nodes -> 2 nodes -> the inner root.
    assert_eq!(
        levels.levels().iter().map(Vec::len).collect::<Vec<_>>(),
        vec![17, 5, 2, 1]
    );
    assert_eq!(
        to_hex(&protoarc_rule::encode_list_root_block(
            RedactionMode::None,
            LeafKind::Message,
            17,
            &levels.inner_root()
        )),
        "5041334301110cc575e02a34a4dd5a1c0ce2a1f232e41972a7ff7b5556bc87d27429c252141c"
    );
}

/// `SPEC.md` §3.1 and §4.3 read directly: element encodings, chunk leaves, the grouping of
/// four, the list root and a parent holding one list. Written from the SPEC text.
mod spec_list {
    use sha2::{Digest as _, Sha256};

    pub const TAG_MESSAGE: &[u8] = b"protoarc:v3:message";
    pub const TAG_ROOT: &[u8] = b"protoarc:v3:list:t16:c16";
    pub const TAG_NODE: &[u8] = b"protoarc:v3:list:node";
    pub const TAG_CHUNK: &[u8] = b"protoarc:v3:list:chunk:c16";
    pub const TAG_BYTES_ROOT: &[u8] = b"protoarc:v3:bytes";
    pub const TAG_BYTES_LEAF: &[u8] = b"protoarc:v3:bytes:leaf";
    pub const TAG_BYTES_NODE: &[u8] = b"protoarc:v3:bytes:node";

    pub fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    pub fn h(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for p in parts {
            hasher.update(p);
        }
        hasher.finalize().into()
    }

    /// `0x02 || i32 LE`.
    pub fn int32(v: i32) -> Vec<u8> {
        let mut out = vec![0x02];
        out.extend_from_slice(&v.to_le_bytes());
        out
    }

    /// `0x09 || varint(len) || bytes`, for `bytes` at or below `inline_bytes_threshold`.
    pub fn bytes_inline(b: &[u8]) -> Vec<u8> {
        let mut out = vec![0x09];
        out.extend(varint(b.len() as u64));
        out.extend_from_slice(b);
        out
    }

    /// `0x0B || varint(len) || utf8`.
    pub fn string_inline(s: &str) -> Vec<u8> {
        let mut out = vec![0x0B];
        out.extend(varint(s.len() as u64));
        out.extend_from_slice(s.as_bytes());
        out
    }

    /// `0x0A || chunk_tree_root`, for `bytes` above `inline_bytes_threshold` (§4.1).
    pub fn bytes_tree(b: &[u8], chunk_size: usize, arity: usize) -> Vec<u8> {
        let mut level: Vec<[u8; 32]> = b
            .chunks(chunk_size)
            .map(|c| h(&[TAG_BYTES_LEAF, &varint(c.len() as u64), c]))
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(arity)
                .map(|g| h(&[TAG_BYTES_NODE, &varint(g.len() as u64), &g.concat()]))
                .collect();
        }
        let root = h(&[TAG_BYTES_ROOT, &varint(b.len() as u64), &level[0]]);
        let mut out = vec![0x0A];
        out.extend_from_slice(&root);
        out
    }

    /// `H(TAG_LIST_CHUNK || varint(n) || value{n})`.
    pub fn chunk_leaf(values: &[Vec<u8>]) -> [u8; 32] {
        h(&[TAG_CHUNK, &varint(values.len() as u64), &values.concat()])
    }

    /// Every level of the tree over `leaves`, leaves first, the inner root last.
    pub fn levels(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
        let mut out = vec![leaves];
        while out.last().unwrap().len() > 1 {
            let next = out
                .last()
                .unwrap()
                .chunks(4)
                .map(|g| h(&[TAG_NODE, &varint(g.len() as u64), &g.concat()]))
                .collect();
            out.push(next);
        }
        out
    }

    /// `H(TAG_LIST_ROOT || leaf_kind || varint(len) || inner_root)`.
    pub fn list_root(leaf_kind: u8, len: usize, inner: [u8; 32]) -> [u8; 32] {
        h(&[TAG_ROOT, &[leaf_kind], &varint(len as u64), &inner])
    }

    pub fn value_leaves(values: &[Vec<u8>]) -> Vec<[u8; 32]> {
        values.chunks(16).map(chunk_leaf).collect()
    }

    pub fn value_list_root(values: &[Vec<u8>]) -> [u8; 32] {
        let levels = levels(value_leaves(values));
        list_root(2, values.len(), levels.last().unwrap()[0])
    }

    pub fn message_list_root(digests: &[[u8; 32]]) -> [u8; 32] {
        let levels = levels(digests.to_vec());
        list_root(1, digests.len(), levels.last().unwrap()[0])
    }

    /// The message digest of a node whose only field, `field`, is a list collection.
    pub fn parent(field: u32, len: usize, root: [u8; 32]) -> [u8; 32] {
        let mut body = varint(1);
        body.extend(varint(field as u64));
        body.push(0x10);
        body.extend(varint(len as u64));
        body.extend_from_slice(&root);
        body.extend(varint(0));
        h(&[TAG_MESSAGE, &body])
    }
}

fn list_node(items: Vec<OwnedValue>) -> OwnedNode {
    OwnedNode {
        kind: NodeKind::Message,
        fields: BTreeMap::from([(1, OwnedValue::Repeated(items))]),
        unknown: Vec::new(),
    }
}

#[test]
fn spec_vector_v3_lists_rederive_from_the_spec_preimages() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();

    // 17 int32 values: two chunk leaves under one node.
    let values: Vec<Vec<u8>> = (0..17).map(spec_list::int32).collect();
    assert_eq!(
        to_hex(&spec_list::chunk_leaf(&values[16..])),
        "1aa12e0e0fab4629bab051d0790a03c145767115cea404542717a14eace91acb"
    );
    let root = spec_list::value_list_root(&values);
    assert_eq!(
        to_hex(&root),
        "47e0eafde2bb632c294561ce053cf20519dec56f8807d0267aec41c86fb0dae9"
    );
    assert_eq!(
        to_hex(&spec_list::parent(1, 17, root)),
        "c0cc8d9aaa260860fcfb6dab93e0abc2c31a829509b8012591051a0f2fc71fa4"
    );

    // 17 message digests: 17 leaves -> 5 -> 2 -> the inner root.
    let digests: Vec<[u8; 32]> = (0..17u8).map(|i| [i; 32]).collect();
    let root = spec_list::message_list_root(&digests);
    assert_eq!(
        to_hex(&root),
        "699af0dff19ca4a0faccb1869029560f1601131c6fd8971d7c43f912e38b843a"
    );
    assert_eq!(
        to_hex(&spec_list::parent(1, 17, root)),
        "fe05e3451d8ad6080dc529cb863916ecfd626425045d0c999a474630bb0c59a4"
    );

    // 65 int32 values: five chunk leaves, so level 1 holds a full group and a group of one.
    let values: Vec<Vec<u8>> = (0..65).map(spec_list::int32).collect();
    let levels = spec_list::levels(spec_list::value_leaves(&values));
    assert_eq!(
        levels.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![5, 2, 1]
    );
    let root = spec_list::value_list_root(&values);
    let node = list_node(
        (0..65)
            .map(|i| OwnedValue::Scalar(Scalar::Int32(i)))
            .collect(),
    );
    assert_eq!(
        hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap(),
        spec_list::parent(1, 65, root)
    );
    assert_eq!(to_hex(&root), V3_LIST_65_VALUES_ROOT);

    // 257 message digests: 257 -> 65 -> 17 -> 5 -> 2 -> 1, a group of one at every level.
    let digests: Vec<[u8; 32]> = (0..257u32)
        .map(|i| spec_list::h(&[&i.to_le_bytes()]))
        .collect();
    let levels = spec_list::levels(digests.clone());
    assert_eq!(
        levels.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![257, 65, 17, 5, 2, 1]
    );
    let root = spec_list::message_list_root(&digests);
    let node = list_node(
        digests
            .iter()
            .map(|d| OwnedValue::MessageDigest(*d))
            .collect(),
    );
    assert_eq!(
        hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap(),
        spec_list::parent(1, 257, root)
    );
    assert_eq!(to_hex(&root), V3_LIST_257_MESSAGES_ROOT);

    // A chunk mixing inline bytes, strings and a chunked bytes value (above the 64-byte
    // inline threshold, so it enters by its chunk-tree digest, tag 0x0A).
    let (owned, encoded) = mixed_values();
    let root = spec_list::value_list_root(&encoded);
    assert_eq!(
        hash_node::<Sha256Hasher>(&list_node(owned), &cfg, RedactionMode::None).unwrap(),
        spec_list::parent(1, encoded.len(), root)
    );
    assert_eq!(to_hex(&root), V3_LIST_MIXED_VALUES_ROOT);
}

const V3_LIST_65_VALUES_ROOT: &str =
    "4e1c6283eff9848fae86b66e15b1f03c9a9f2bd35e7d15cae710761c2442ae17";
const V3_LIST_257_MESSAGES_ROOT: &str =
    "1e862be8f120bae028a17e4617769b93136fe56a8b44f1b80ad6e5298c882c3d";
const V3_LIST_MIXED_VALUES_ROOT: &str =
    "d23b6464bb6b3396094094214dd78c4275054ce8a3162ef83eba829a9bfc526a";

/// 17 values: inline bytes, inline strings and one 100-byte value (chunked at 32 bytes).
fn mixed_values() -> (Vec<OwnedValue>, Vec<Vec<u8>>) {
    let mut owned = Vec::new();
    let mut encoded = Vec::new();
    for i in 0..17u8 {
        match i % 3 {
            0 => {
                owned.push(OwnedValue::Bytes(vec![i; i as usize]));
                encoded.push(spec_list::bytes_inline(&vec![i; i as usize]));
            }
            1 => {
                let s = format!("s{i}");
                encoded.push(spec_list::string_inline(&s));
                owned.push(OwnedValue::String(s));
            }
            _ if i == 5 => {
                let big: Vec<u8> = (0..100u8).collect();
                encoded.push(spec_list::bytes_tree(&big, 32, 4));
                owned.push(OwnedValue::Bytes(big));
            }
            _ => {
                owned.push(OwnedValue::Scalar(Scalar::Int32(i as i32)));
                encoded.push(spec_list::int32(i as i32));
            }
        }
    }
    (owned, encoded)
}

/// An element proof assembled from `spec_list`'s digests alone verifies against the
/// SPEC-derived parent digest: element 40 of 65 int32 values sits at offset 8 of chunk 2,
/// whose group at level 0 is chunks 0..4 and whose group at level 1 is both nodes.
#[test]
fn spec_vector_v3_element_proof_from_the_spec_preimages_verifies() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let values: Vec<Vec<u8>> = (0..65).map(spec_list::int32).collect();
    let levels = spec_list::levels(spec_list::value_leaves(&values));
    let parent = spec_list::parent(1, 65, spec_list::value_list_root(&values));
    let sha = |d: [u8; 32]| TreeHash::sha256(d);
    let int = |i: i32| ProofValue::Scalar(Scalar::Int32(i));
    let path = protoarc_rule::CollectionPath {
        kind: protoarc_rule::LeafKind::Values,
        len: 65,
        chunk_before: (32..40).map(int).collect(),
        chunk_after: (41..48).map(int).collect(),
        levels: vec![
            protoarc_rule::CollectionLevel {
                left: vec![sha(levels[0][0]), sha(levels[0][1])],
                right: vec![sha(levels[0][3])],
            },
            protoarc_rule::CollectionLevel {
                left: vec![],
                right: vec![sha(levels[1][1])],
            },
        ],
    };
    let proof = FieldProof {
        path: FieldPath::new(vec![PathStep::index(1, 40)]),
        value: int(40),
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::index(1, 40),
            sibling_fields: BTreeMap::new(),
            collection_siblings: CollectionSiblings::Collection(path.clone()),
            unknown: Vec::new(),
        }],
    };
    assert!(verify_proof(sha(parent), &proof, &cfg, RedactionMode::None));

    // Another value at index 40 does not verify.
    let mut wrong = proof.clone();
    wrong.value = int(41);
    assert!(!verify_proof(
        sha(parent),
        &wrong,
        &cfg,
        RedactionMode::None
    ));
}

#[test]
fn v3_decoder_refuses_an_inline_list_above_the_threshold() {
    // `0x0E` is only for count <= COLLECTION_THRESHOLD (SPEC.md §3.1); 17 int32 values
    // inline would be a second digest for a list format v3 commits as a collection.
    let mut body = vec![0x01, 0x01, 0x0E, 0x11];
    for i in 0..17 {
        body.extend(spec_list::int32(i));
    }
    body.push(0);
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &body, Some(64)),
        Err(RuleError::InvalidCollectionShape)
    );
    let mut block = b"PA3M".to_vec();
    block.extend_from_slice(&body);
    assert_eq!(
        decode_node_block(&block, Some(64)),
        Err(RuleError::InvalidCollectionShape)
    );
    // Sixteen inline values decode.
    let mut body = vec![0x01, 0x01, 0x0E, 0x10];
    for i in 0..16 {
        body.extend(spec_list::int32(i));
    }
    body.push(0);
    decode_node_body(NodeKind::Message, RedactionMode::None, &body, Some(64)).unwrap();
}

#[test]
fn v3_decoder_refuses_a_collection_at_or_below_the_threshold_and_nested_collections() {
    // A collection value saying it holds 16 elements is not format v3: 16 is inline.
    let mut body = vec![0x01, 0x01, 0x10, 16];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &body, Some(64)),
        Err(RuleError::InvalidCollectionShape)
    );
    // A collection inside a repeated list is a nested collection.
    let mut body = vec![0x01, 0x01, 0x0E, 0x01, 0x10, 17];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    assert_eq!(
        decode_node_body(NodeKind::Message, RedactionMode::None, &body, Some(64)),
        Err(RuleError::NestedCollection)
    );
}

// ── mode PLAIN_HASH and BLAKE3 ─────────────────────────────────────────

/// `H(parts...)` under SHA-256 or BLAKE3, computed straight from the preimage.
fn h(blake: bool, parts: &[&[u8]]) -> [u8; 32] {
    if blake {
        let mut x = blake3::Hasher::new();
        for p in parts {
            x.update(p);
        }
        *x.finalize().as_bytes()
    } else {
        let mut x = sha2::Sha256::new();
        for p in parts {
            x.update(p);
        }
        x.finalize().into()
    }
}

fn ph_sample() -> OwnedNode {
    let mut fields = BTreeMap::new();
    fields.insert(1, OwnedValue::Scalar(Scalar::Int32(7)));
    fields.insert(2, OwnedValue::String("0123456789abcdef".into()));
    fields.insert(
        3,
        OwnedValue::Repeated(vec![
            OwnedValue::Scalar(Scalar::Int32(1)),
            OwnedValue::Scalar(Scalar::Int32(2)),
        ]),
    );
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("a"), OwnedValue::Scalar(Scalar::Bool(true)));
    fields.insert(4, OwnedValue::Map(map));
    OwnedNode {
        kind: NodeKind::Message,
        fields,
        unknown: Vec::new(),
    }
}

/// The PLAIN_HASH digest of `ph_sample()` built from its preimages by hand (SPEC §4.4),
/// independently of the encoder.
fn ph_sample_by_hand(blake: bool) -> [u8; 32] {
    let v = TAG_PH_VALUE;
    let v1 = h(blake, &[v, &[0x02], &7i32.to_le_bytes()]);
    let v2 = h(blake, &[v, &[0x0b, 16], b"0123456789abcdef"]);
    let e1 = h(blake, &[v, &[0x02], &1i32.to_le_bytes()]);
    let e2 = h(blake, &[v, &[0x02], &2i32.to_le_bytes()]);
    // Each element and map value commits its kind beside its digest.
    let v3 = h(blake, &[v, &[0x0e, 2], &[0x02], &e1, &[0x02], &e2]);
    let val = h(blake, &[v, &[0x01, 1]]);
    let entry = h(blake, &[TAG_PH_MAP_ENTRY, &[0x04, 1, b'a'], &[0x01], &val]);
    let v4 = h(blake, &[v, &[0x0f, 1], &entry]);
    h(
        blake,
        &[
            TAG_PH_MESSAGE,
            &[4],
            &[1, 0x02],
            &v1,
            &[2, 0x0b],
            &v2,
            &[3, 0x0e],
            &v3,
            &[4, 0x0f],
            &v4,
            &[0],
        ],
    )
}

/// SPEC §5 vector 10: `ph_sample()` under PLAIN_HASH.
const PH_SAMPLE_SHA256: &str = "a9d8c4a0a4715c1f14fe1cc0354c1c1a98fe7fd8709dbaa4b706954bd521af49";
const PH_SAMPLE_BLAKE3: &str = "fda297174c30c323820df803f997cf3f17c3926bb6fdf710a98bf2a151d6d4ad";

#[test]
fn spec_vector_plain_hash_node_under_sha256_and_blake3() {
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
    let node = ph_sample();
    let sha = hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::PlainHash).unwrap();
    let blake = hash_node::<Blake3Hasher>(&node, &cfg, RedactionMode::PlainHash).unwrap();
    assert_eq!(sha, ph_sample_by_hand(false));
    assert_eq!(blake, ph_sample_by_hand(true));
    eprintln!(
        "vector 10: sha256 {} blake3 {}",
        to_hex(&sha),
        to_hex(&blake)
    );
    assert_eq!(to_hex(&sha), PH_SAMPLE_SHA256);
    assert_eq!(to_hex(&blake), PH_SAMPLE_BLAKE3);
    // The dynamic hashers agree, and the two modes and two algorithms give four roots.
    let dyn_blake =
        hash_node_dyn(&Blake3Alg::new(), &cfg, RedactionMode::PlainHash, &node).unwrap();
    assert_eq!(
        dyn_blake,
        TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, blake)
    );
    let none = hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::None).unwrap();
    let none_blake = hash_node::<Blake3Hasher>(&node, &cfg, RedactionMode::None).unwrap();
    let all = [sha, blake, none, none_blake];
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(all[i], all[j]);
        }
    }

    // The stored block is `PH3M || body`, the same body as mode NONE's under a new magic, and
    // verifies only as PLAIN_HASH.
    let block = encode_node_block(&node_th(&node), &cfg, RedactionMode::PlainHash).unwrap();
    let none_block = encode_node_block(&node_th(&node), &cfg, RedactionMode::None).unwrap();
    assert_eq!(&block[..4], b"PH3M");
    assert_eq!(&block[4..], &none_block[4..]);
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(sha),
            &block,
            &Sha256Alg::new(),
            RedactionMode::PlainHash
        ),
        Ok(NodeKind::Message)
    );
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(sha),
            &block,
            &Sha256Alg::new(),
            RedactionMode::None
        ),
        Err(RuleError::RedactionModeMismatch {
            expected: RedactionMode::None,
            found: RedactionMode::PlainHash
        })
    );
}

fn node_th(node: &OwnedNode) -> OwnedNode {
    OwnedNode {
        kind: node.kind,
        fields: node.fields.clone(),
        unknown: node.unknown.clone(),
    }
}

#[test]
fn spec_vector_plain_hash_stubs_keep_the_digest() {
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
    let sha_alg = Sha256Alg::new();
    let blake_alg = Blake3Alg::new();
    for blake in [false, true] {
        let digest = |n: &OwnedNode| {
            if blake {
                hash_node::<Blake3Hasher>(n, &cfg, RedactionMode::PlainHash).unwrap()
            } else {
                hash_node::<Sha256Hasher>(n, &cfg, RedactionMode::PlainHash).unwrap()
            }
        };
        let base = ph_sample();
        let root = digest(&base);
        let v = TAG_PH_VALUE;
        // The whole string field, one list element, the whole list, the map value.
        let mut a = ph_sample();
        a.fields.insert(
            2,
            OwnedValue::Stub(
                FieldKindTag::StringInline,
                h(blake, &[v, &[0x0b, 16], b"0123456789abcdef"]),
            ),
        );
        assert_eq!(digest(&a), root);
        let mut b = ph_sample();
        b.fields.insert(
            3,
            OwnedValue::Repeated(vec![
                OwnedValue::Stub(
                    FieldKindTag::Int32,
                    h(blake, &[v, &[0x02], &1i32.to_le_bytes()]),
                ),
                OwnedValue::Scalar(Scalar::Int32(2)),
            ]),
        );
        assert_eq!(digest(&b), root);
        let mut map = BTreeMap::new();
        map.insert(
            MapKey::from("a"),
            OwnedValue::Stub(FieldKindTag::Bool, h(blake, &[v, &[0x01, 1]])),
        );
        let mut c = ph_sample();
        c.fields.insert(4, OwnedValue::Map(map));
        assert_eq!(digest(&c), root);
        // A wrong kind on a stub changes the digest: the kind is committed, at a field
        // entry, at a list element and at a map value.
        let mut d = ph_sample();
        d.fields.insert(
            2,
            OwnedValue::Stub(
                FieldKindTag::BytesInline,
                h(blake, &[v, &[0x0b, 16], b"0123456789abcdef"]),
            ),
        );
        assert_ne!(digest(&d), root);
        let mut e = ph_sample();
        e.fields.insert(
            3,
            OwnedValue::Repeated(vec![
                OwnedValue::Stub(
                    FieldKindTag::Int64,
                    h(blake, &[v, &[0x02], &1i32.to_le_bytes()]),
                ),
                OwnedValue::Scalar(Scalar::Int32(2)),
            ]),
        );
        assert_ne!(digest(&e), root, "a list element stub's kind is committed");
        let mut map = BTreeMap::new();
        map.insert(
            MapKey::from("a"),
            OwnedValue::Stub(FieldKindTag::Int32, h(blake, &[v, &[0x01, 1]])),
        );
        let mut f = ph_sample();
        f.fields.insert(4, OwnedValue::Map(map));
        assert_ne!(digest(&f), root, "a map value stub's kind is committed");
        // A value whose digest is its bare payload digest (`0x0A`, `0x0C`, `0x0D`) cannot be
        // relabelled either: a stored message element rewritten as `BytesTree` (the same 32
        // bytes after another kind byte) no longer verifies.
        let mut m = ph_sample();
        m.fields.insert(
            3,
            OwnedValue::Repeated(vec![OwnedValue::MessageDigest([9; 32])]),
        );
        let block = encode_node_block(&m, &cfg, RedactionMode::PlainHash).unwrap();
        let at = block
            .windows(33)
            .position(|w| w[0] == 0x0d && w[1..] == [9; 32])
            .unwrap();
        let mut relabelled = block.clone();
        relabelled[at] = FieldKindTag::BytesTree as u8;
        let (alg, expected): (&dyn HasherAlg, TreeHash) = if blake {
            (
                &blake_alg,
                TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, digest(&m)),
            )
        } else {
            (&sha_alg, TreeHash::sha256(digest(&m)))
        };
        assert_eq!(
            verify_stored_block(expected, &block, alg, RedactionMode::PlainHash),
            Ok(NodeKind::Message)
        );
        assert_eq!(
            verify_stored_block(expected, &relabelled, alg, RedactionMode::PlainHash),
            Err(RuleError::BlockDigestMismatch),
            "a message element relabelled as BytesTree keeps its digest"
        );
    }
    // Mode NONE refuses the same stub by name.
    let mut a = ph_sample();
    a.fields
        .insert(2, OwnedValue::Stub(FieldKindTag::StringInline, [0; 32]));
    assert_eq!(
        hash_node::<Sha256Hasher>(&a, &cfg, RedactionMode::None),
        Err(RuleError::StubRefused {
            mode: RedactionMode::None,
            kind: FieldKindTag::StringInline as u8
        })
    );
}

/// A mode `PLAIN_HASH` map body whose keys are out of order or repeated has no digest
/// (SPEC §4.4): a map proof cannot show a key appears once, so the hasher refuses such a
/// body rather than commit two values for one key.
#[test]
fn plain_hash_map_keys_must_ascend_to_be_hashed() {
    let sha = Sha256Alg::new();
    // `PH3M || 1 field: 4 -> map of 2 entries (string keys, bool values) || no unknowns`.
    let block = |k0: u8, k1: u8| {
        let mut b = b"PH3M".to_vec();
        b.extend_from_slice(&[1, 4, 0x0f, 2, 0x04, 1, k0, 0x01, 1, 0x04, 1, k1, 0x01, 0, 0]);
        b
    };
    let anything = TreeHash::sha256([0; 32]);
    let check = |b: &[u8]| verify_stored_block(anything, b, &sha, RedactionMode::PlainHash);
    assert_eq!(
        check(&block(b'a', b'b')),
        Err(RuleError::BlockDigestMismatch)
    );
    assert_eq!(
        check(&block(b'b', b'a')),
        Err(RuleError::NonAscendingMapKey)
    );
    assert_eq!(
        check(&block(b'a', b'a')),
        Err(RuleError::NonAscendingMapKey)
    );
}

/// SPEC §5 vector 11: `{ 1: [int32 0, 1, ..., 16] }` under PLAIN_HASH, a list collection
/// whose chunk leaves are over their elements' digests.
const PH_LIST_SHA256: &str = "44a3d84a26cd5bf240ee4811db7e328e122a00cb284134ce9ba4e943f3dafddd";
const PH_LIST_BLAKE3: &str = "bec5c93f404bd3ef5e002c08334d1260ba2717efb3e758cc1865169872a6474b";

#[test]
fn spec_vector_plain_hash_list_collection() {
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
    let mut fields = BTreeMap::new();
    fields.insert(
        1,
        OwnedValue::Repeated(
            (0..17)
                .map(|i| OwnedValue::Scalar(Scalar::Int32(i)))
                .collect(),
        ),
    );
    let node = OwnedNode {
        kind: NodeKind::Message,
        fields,
        unknown: Vec::new(),
    };
    let mut got = Vec::new();
    for blake in [false, true] {
        let e: Vec<[u8; 32]> = (0..17i32)
            .map(|i| h(blake, &[TAG_PH_VALUE, &[0x02], &i.to_le_bytes()]))
            .collect();
        // Each chunk element commits its kind (`0x02` Int32) beside its digest.
        let mut leaf0: Vec<&[u8]> = vec![TAG_PH_LIST_CHUNK, &[16]];
        for d in &e[..16] {
            leaf0.push(&[0x02]);
            leaf0.push(d.as_slice());
        }
        let leaf0 = h(blake, &leaf0);
        let leaf1 = h(blake, &[TAG_PH_LIST_CHUNK, &[1], &[0x02], &e[16]]);
        let inner = h(blake, &[TAG_PH_LIST_NODE, &[2], &leaf0, &leaf1]);
        let list_root = h(blake, &[TAG_PH_LIST_ROOT, &[2, 17], &inner]);
        let v = h(blake, &[TAG_PH_VALUE, &[0x10, 17], &list_root]);
        let expected = h(blake, &[TAG_PH_MESSAGE, &[1, 1, 0x10], &v, &[0]]);
        let actual = if blake {
            hash_node::<Blake3Hasher>(&node, &cfg, RedactionMode::PlainHash).unwrap()
        } else {
            hash_node::<Sha256Hasher>(&node, &cfg, RedactionMode::PlainHash).unwrap()
        };
        assert_eq!(actual, expected);
        got.push(to_hex(&actual));
        // A stub of element 16 keeps the digest; the same stub with another kind does not.
        let hash = |n: &OwnedNode| {
            if blake {
                hash_node::<Blake3Hasher>(n, &cfg, RedactionMode::PlainHash).unwrap()
            } else {
                hash_node::<Sha256Hasher>(n, &cfg, RedactionMode::PlainHash).unwrap()
            }
        };
        let with_last = |kind: FieldKindTag| {
            let mut items: Vec<OwnedValue> = (0..16)
                .map(|i| OwnedValue::Scalar(Scalar::Int32(i)))
                .collect();
            items.push(OwnedValue::Stub(kind, e[16]));
            let mut fields = BTreeMap::new();
            fields.insert(1, OwnedValue::Repeated(items));
            OwnedNode {
                kind: NodeKind::Message,
                fields,
                unknown: Vec::new(),
            }
        };
        assert_eq!(hash(&with_last(FieldKindTag::Int32)), expected);
        assert_ne!(
            hash(&with_last(FieldKindTag::Uint32)),
            expected,
            "a chunk element stub's kind is committed"
        );
    }
    eprintln!("vector 11: {got:?}");
    assert_eq!(got, [PH_LIST_SHA256, PH_LIST_BLAKE3]);
}

/// SPEC §5 vector 12: `ProtoArcProfile` (`PARC3` v1) canonical bytes and `algorithm_set_digest`.
const PROFILE_VECTOR_BYTES_HEX: &str = "50415243330102010200408020041010";
const PROFILE_VECTOR_SHA256: &str =
    "2e407a83eaeb99864572d18b60ee757b0fa302f3e68ad2f9eba41a8c24ccf2ae";
const PROFILE_VECTOR_BLAKE3: &str =
    "9c8ec70a17c1c27b6cb26031eba421951b7e3ee8b44c6bea5e46297531f3bf8d";

#[test]
fn spec_vector_12_proto_arc_profile_and_algorithm_set_digest() {
    let cfg = ChunkTreeConfig::new(64, 4096, 4).unwrap();
    let profile = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
    let encoded = profile.encode();
    assert_eq!(to_hex(&encoded), PROFILE_VECTOR_BYTES_HEX);
    assert_eq!(encoded.len(), 16);
    assert_eq!(ProtoArcProfile::decode(&encoded).unwrap(), profile);

    let sha_digest = profile.algorithm_set_digest::<Sha256Hasher>();
    let blake_digest = profile.algorithm_set_digest::<Blake3Hasher>();

    let preimage_sha = h(false, &[TAG_PROFILE_ALGS, &[0x02, 0x01, 0x02]]);
    let preimage_blake = h(true, &[TAG_PROFILE_ALGS, &[0x02, 0x01, 0x02]]);
    assert_eq!(sha_digest, TreeHash::sha256(preimage_sha));
    assert_eq!(
        blake_digest,
        TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, preimage_blake)
    );
    assert_eq!(to_hex(sha_digest.as_bytes()), PROFILE_VECTOR_SHA256);
    assert_eq!(to_hex(blake_digest.as_bytes()), PROFILE_VECTOR_BLAKE3);

    // Invariant across RedactionMode and ChunkTreeConfig changes (Q21).
    let other = ProtoArcProfile::new(
        &[AlgorithmId::BLAKE3, AlgorithmId::SHA256],
        RedactionMode::PlainHash,
        ChunkTreeConfig::new(128, 1024, 2).unwrap(),
    )
    .unwrap();
    assert_eq!(other.algorithm_set_digest::<Sha256Hasher>(), sha_digest);
    assert_eq!(other.algorithm_set_digest::<Blake3Hasher>(), blake_digest);
}
