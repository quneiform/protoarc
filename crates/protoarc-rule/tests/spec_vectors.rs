#![cfg(feature = "alloc")]

use std::collections::BTreeMap;

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, CollectionProof, CollectionSiblings, DecodedValue, FieldKindTag,
    FieldPath, FieldProof, FieldVisitor, HashAlgorithm, KeyedMapAbsenceProof,
    KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep, KeyedMapUpdateWitness,
    MapEntryVisitor, MapFieldAbsenceProof, MapKey, MapKeyRef, MapView, NodeKind, NodeView,
    PathStep, ProofStep, ProofValue, RepeatedView, RuleError, RuleHasher, RuleHasherAlg, Scalar,
    Sha256Alg, Sha256Hasher, TreeHash, UnknownField, UnknownVisitor, UpdateWitness, ValueVisitor,
    VecSink, WireType, WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode,
    WitnessOp, decode_node_block, decode_node_body, encode_node_block, hash_bytes_leaf,
    hash_bytes_value, hash_collection_root, hash_collection_root_with, hash_node, hash_node_dyn,
    hash_string_leaf, hash_string_value, keyed_map_radix, verify_and_update_batch,
    verify_and_update_batch_sha256, verify_and_update_keyed_map,
    verify_and_update_keyed_map_sha256, verify_and_update_root_sha256, verify_collection_proof,
    verify_keyed_map_absence, verify_keyed_map_inclusion, verify_map_field_absence, verify_proof,
    verify_stored_block, write_node_body,
};
use sha2::Digest as _;

// Test-only unnamed secondary RuleHasher (custom AlgorithmId(2)) to verify multi-algorithm
// parameterization without naming any non-SHA-256 algorithm in protoarc-rule.
#[derive(Debug, Clone)]
struct AltTestHasher(sha2::Sha256);

impl RuleHasher for AltTestHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(2) {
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
    let empty_block = encode_node_block(&empty, &cfg).unwrap();
    assert_eq!(empty_block, b"PAB3\x00\x00");
    let empty_hash = hash_node::<Sha256Hasher>(&empty, &cfg).unwrap();
    assert_eq!(
        empty_hash,
        <[u8; 32]>::from(sha2::Sha256::digest(b"protoarc:v2:message\x00\x00"))
    );
    assert_eq!(
        verify_stored_block(
            TreeHash::sha256(empty_hash),
            &empty_block,
            &Sha256Alg::new()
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
    write_node_body::<Sha256Hasher>(&sub, &cfg, &mut sink).unwrap();
    assert_eq!(sink.0.len(), 27);
    assert_eq!(
        to_hex(&sink.0),
        "02010207000000020b103031323334353637383961626364656600"
    );

    let block = encode_node_block(&sub, &cfg).unwrap();
    assert_eq!(block.len(), 31);
    assert_eq!(&block[..4], b"PAB3");
    assert_eq!(&block[4..], &sink.0[..]);

    let sub_hash = hash_node::<Sha256Hasher>(&sub, &cfg).unwrap();
    assert_eq!(
        to_hex(&sub_hash),
        "29c2e0658b22189c8df3bd792f5da0eef4f55aaa6c3e0ef1cbbc22c43b970585"
    );
    assert_eq!(
        hash_node_dyn(&Sha256Alg::new(), &cfg, &sub).unwrap(),
        TreeHash::sha256(sub_hash)
    );
    assert_eq!(
        verify_stored_block(TreeHash::sha256(sub_hash), &block, &Sha256Alg::new()),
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

    // Bucket block uses PABB magic and protoarc:v2:bucket domain tag.
    let mut fields = BTreeMap::new();
    fields.insert(1, OwnedValue::MessageDigest([0x11; 32]));
    let bucket = OwnedNode {
        kind: NodeKind::Bucket,
        fields,
        unknown: Vec::new(),
    };
    let bblock = encode_node_block(&bucket, &cfg).unwrap();
    assert_eq!(&bblock[..4], b"PABB");
    let bhash = hash_node::<Sha256Hasher>(&bucket, &cfg).unwrap();
    assert_eq!(
        verify_stored_block(TreeHash::sha256(bhash), &bblock, &Sha256Alg::new()),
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
        f64_hashes.push(hash_node::<Sha256Hasher>(&node, &cfg).unwrap());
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
        f32_hashes.push(hash_node::<Sha256Hasher>(&node, &cfg).unwrap());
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

    let block = encode_node_block(&node, &cfg_small).unwrap();
    let sha_digest = hash_node::<Sha256Hasher>(&node, &cfg_small).unwrap();
    assert_eq!(
        verify_stored_block(TreeHash::sha256(sha_digest), &block, &Sha256Alg::new()),
        Ok(NodeKind::Message)
    );
    let decoded = decode_node_block(&block, Some(64)).unwrap();
    assert_eq!(
        decoded.fields.get(&9),
        Some(&DecodedValue::BytesTree(d_chunked))
    );
    assert_eq!(decoded.unknown.len(), 1);

    // Multi-algorithm root differs from SHA-256 and encodes its own PABB/PAB3 block.
    let alt_alg = RuleHasherAlg::<AltTestHasher>::new();
    let alt_root = hash_node_dyn(&alt_alg, &cfg_small, &node).unwrap();
    assert_eq!(alt_root.algorithm_id().as_u8(), 2);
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
    let old_root = TreeHash::sha256(hash_node::<Sha256Hasher>(&node, &cfg).unwrap());

    // 1. FieldProof with BytesDigest & StringDigest redaction (no salt).
    let proof = FieldProof {
        path: FieldPath::fields(&[1]),
        value: ProofValue::Scalar(Scalar::Uint32(10)),
        steps: vec![ProofStep {
            kind: NodeKind::Message,
            step: PathStep::field(1),
            sibling_fields: BTreeMap::from([
                (2, ProofValue::BytesDigest(big_digest)),
                (3, ProofValue::StringDigest(big_str_digest)),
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
    assert!(verify_proof(old_root, &proof, &cfg));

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
                (2, ProofValue::BytesDigest(big_digest)),
                (3, ProofValue::StringDigest(big_str_digest)),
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
            (2, ProofValue::BytesDigest(big_digest)),
            (3, ProofValue::StringDigest(big_str_digest)),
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
        TreeHash::sha256(hash_node::<Sha256Hasher>(&expected_after_set_node, &cfg).unwrap())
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
                (2, ProofValue::BytesDigest(big_digest)),
                (3, ProofValue::StringDigest(big_str_digest)),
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
            (2, ProofValue::BytesDigest(big_digest)),
            (3, ProofValue::StringDigest(big_str_digest)),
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
        TreeHash::sha256(hash_node::<Sha256Hasher>(&expected_batch_node, &cfg).unwrap())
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
        decode_node_body(NodeKind::Message, &non_minimal, Some(64)),
        Err(RuleError::NonCanonicalVarint)
    );

    // Field number 0.
    let field_zero = [0x01, 0x00, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, &field_zero, Some(64)),
        Err(RuleError::InvalidFieldNumber(0))
    );

    // Duplicate field number (1, 1).
    let dup_field = [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, &dup_field, Some(64)),
        Err(RuleError::NonAscendingFieldNumber { prev: 1, got: 1 })
    );

    // Descending field number (2, 1).
    let desc_field = [0x02, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, &desc_field, Some(64)),
        Err(RuleError::NonAscendingFieldNumber { prev: 2, got: 1 })
    );

    // Invalid bool byte 2.
    let bad_bool = [0x01, 0x01, FieldKindTag::Bool as u8, 0x02, 0x00];
    assert_eq!(
        decode_node_body(NodeKind::Message, &bad_bool, Some(64)),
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
        decode_node_body(NodeKind::Message, &bad_utf8, Some(64)),
        Err(RuleError::InvalidUtf8)
    );

    // Heterogeneous map keys (Bool followed by Int).
    let mut hetero_map = vec![0x01, 0x01, FieldKindTag::Map as u8, 0x02];
    hetero_map.extend_from_slice(&[0x01, 0x00, 0x01, 0x01]);
    hetero_map.push(0x02);
    hetero_map.extend_from_slice(&1i64.to_le_bytes());
    hetero_map.extend_from_slice(&[0x01, 0x01, 0x00]);
    assert_eq!(
        decode_node_body(NodeKind::Message, &hetero_map, Some(64)),
        Err(RuleError::NonUniformMapKeyType)
    );

    // Trailing bytes.
    let trailing = [0x00, 0x00, 0x99];
    assert_eq!(
        decode_node_body(NodeKind::Message, &trailing, Some(64)),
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
    let h_leaf1 = hash_node::<Sha256Hasher>(&leaf1, &cfg).unwrap();
    let h_leaf2 = hash_node::<Sha256Hasher>(&leaf2, &cfg).unwrap();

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
    let old_inner2 = TreeHash::sha256(hash_node::<Sha256Hasher>(&internal2, &cfg).unwrap());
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
    let ha = hash_node::<Sha256Hasher>(&leaf_a, &cfg).unwrap();
    let hb = hash_node::<Sha256Hasher>(&leaf_b, &cfg).unwrap();
    let hc = hash_node::<Sha256Hasher>(&leaf_c, &cfg).unwrap();

    let sub_ab = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n1_a) + 2, OwnedValue::MessageDigest(ha)),
            (u32::from(n1_b) + 2, OwnedValue::MessageDigest(hb)),
        ]),
        unknown: Vec::new(),
    };
    let h_ab = hash_node::<Sha256Hasher>(&sub_ab, &cfg).unwrap();
    let root3_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_a) + 2, OwnedValue::MessageDigest(h_ab)),
            (u32::from(n0_c) + 2, OwnedValue::MessageDigest(hc)),
        ]),
        unknown: Vec::new(),
    };
    let old_inner3 = TreeHash::sha256(hash_node::<Sha256Hasher>(&root3_node, &cfg).unwrap());
    let old_root3 = hash_collection_root(3, Some(old_inner3)).unwrap();

    let root2_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_a) + 2, OwnedValue::MessageDigest(ha)),
            (u32::from(n0_c) + 2, OwnedValue::MessageDigest(hc)),
        ]),
        unknown: Vec::new(),
    };
    let expected_inner2 = TreeHash::sha256(hash_node::<Sha256Hasher>(&root2_node, &cfg).unwrap());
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
    let expected_uncollapsed_inner2 =
        TreeHash::sha256(hash_node::<Sha256Hasher>(&uncollapsed_root2_node, &cfg).unwrap());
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
    let h1 = hash_node::<Sha256Hasher>(&leaf1, &cfg).unwrap();
    let h2 = hash_node::<Sha256Hasher>(&leaf2, &cfg).unwrap();
    let h3 = hash_node::<Sha256Hasher>(&leaf3, &cfg).unwrap();

    // Depth-2 internal bucket holding {k1, k2}, wrapped in a 1-slot depth-1 internal bucket.
    let sub_depth2 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n2_1) + 2, OwnedValue::MessageDigest(h1)),
            (u32::from(n2_2) + 2, OwnedValue::MessageDigest(h2)),
        ]),
        unknown: Vec::new(),
    };
    let h_depth2 = hash_node::<Sha256Hasher>(&sub_depth2, &cfg).unwrap();
    let sub_depth1 = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(u32::from(n1_1) + 2, OwnedValue::MessageDigest(h_depth2))]),
        unknown: Vec::new(),
    };
    let h_depth1 = hash_node::<Sha256Hasher>(&sub_depth1, &cfg).unwrap();

    let root3_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (u32::from(n0_1) + 2, OwnedValue::MessageDigest(h_depth1)),
            (u32::from(n0_3) + 2, OwnedValue::MessageDigest(h3)),
        ]),
        unknown: Vec::new(),
    };
    let old_inner3 = TreeHash::sha256(hash_node::<Sha256Hasher>(&root3_node, &cfg).unwrap());
    let old_root3 = hash_collection_root(3, Some(old_inner3)).unwrap();

    let expected_root2_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([(u32::from(n0_1) + 2, OwnedValue::MessageDigest(h_depth1))]),
        unknown: Vec::new(),
    };
    let expected_inner2 =
        TreeHash::sha256(hash_node::<Sha256Hasher>(&expected_root2_node, &cfg).unwrap());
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
    let single_leaf_inner =
        TreeHash::sha256(hash_node::<Sha256Hasher>(&root3_single_leaf_node, &cfg).unwrap());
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
        if self.prefix_len >= 18 && &self.prefix[..18] == b"protoarc:v2:mapkey" {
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
    let h_multi = hash_node::<CollidingRadixHasher>(&multi_leaf, &cfg).unwrap();
    let h_single = hash_node::<CollidingRadixHasher>(&single_leaf, &cfg).unwrap();

    // Depth 63 (64th nibble): sibling at nibble 1 (`slot 3`), target k3 at nibble 2 (`slot 4`).
    let depth63_node = OwnedNode {
        kind: NodeKind::Bucket,
        fields: BTreeMap::from([
            (3, OwnedValue::MessageDigest(h_multi)),
            (4, OwnedValue::MessageDigest(h_single)),
        ]),
        unknown: Vec::new(),
    };
    let mut cur = hash_node::<CollidingRadixHasher>(&depth63_node, &cfg).unwrap();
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
        cur = hash_node::<CollidingRadixHasher>(&parent, &cfg).unwrap();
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
    )
    .unwrap();
    for _ in 0..63 {
        let parent = OwnedNode {
            kind: NodeKind::Bucket,
            fields: BTreeMap::from([(3, OwnedValue::MessageDigest(new_cur))]),
            unknown: Vec::new(),
        };
        new_cur = hash_node::<CollidingRadixHasher>(&parent, &cfg).unwrap();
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
    let alg2 = AlgorithmId::from_u8(2).unwrap();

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
            hash_node::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg),
            Err(RuleError::InvalidAlgorithmId(2))
        );
        let mut sink = VecSink::default();
        assert_eq!(
            write_node_body::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg, &mut sink),
            Err(RuleError::InvalidAlgorithmId(2))
        );
        assert_eq!(
            hash_node_dyn(&sha, &cfg, &node),
            Err(RuleError::InvalidAlgorithmId(2))
        );
        assert_eq!(
            encode_node_block(&node, &cfg),
            Err(RuleError::InvalidAlgorithmId(2))
        );
        assert_eq!(
            encode_node_block_with(&sha, &node, &cfg),
            Err(RuleError::InvalidAlgorithmId(2))
        );
    }

    for node in make_cases(h_sha) {
        let h_static = hash_node::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg).unwrap();
        let h_dyn = hash_node_dyn(&sha, &cfg, &node).unwrap();
        assert_eq!(h_static, h_dyn);
        let b1 = encode_node_block(&node, &cfg).unwrap();
        let b2 = encode_node_block_with(&sha, &node, &cfg).unwrap();
        assert_eq!(b1, b2);
        let mut sink = VecSink::default();
        write_node_body::<TreeHashTestHasher<Sha256Hasher>>(&node, &cfg, &mut sink).unwrap();
        assert_eq!(&b1[4..], sink.0.as_slice());
    }

    // Active root = Alt (2): h_sha (1) MUST be rejected; h_alt (2) MUST succeed.
    for node in make_cases(h_sha) {
        assert_eq!(
            hash_node::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        let mut sink = VecSink::default();
        assert_eq!(
            write_node_body::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg, &mut sink),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        assert_eq!(
            hash_node_dyn(&alt, &cfg, &node),
            Err(RuleError::InvalidAlgorithmId(1))
        );
        assert_eq!(
            encode_node_block_with(&alt, &node, &cfg),
            Err(RuleError::InvalidAlgorithmId(1))
        );
    }

    for node in make_cases(h_alt) {
        let h_static = hash_node::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg).unwrap();
        let h_dyn = hash_node_dyn(&alt, &cfg, &node).unwrap();
        assert_eq!(h_static, h_dyn);
        let block = encode_node_block_with(&alt, &node, &cfg).unwrap();
        let mut sink = VecSink::default();
        write_node_body::<TreeHashTestHasher<AltTestHasher>>(&node, &cfg, &mut sink).unwrap();
        assert_eq!(&block[4..], sink.0.as_slice());
    }

    // Collection root helpers must also reject mismatched inner TreeHash algorithms.
    assert_eq!(
        hash_collection_root(1, Some(h_alt)),
        Err(RuleError::InvalidAlgorithmId(2))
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
    assert!(!verify_proof(h_sha, &bad_proof, &cfg));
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
        &cfg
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
        Err(RuleError::InvalidAlgorithmId(2))
    );
}
