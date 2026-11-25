#![no_std]

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldVisitor, MapKeyRef, MapView, NodeKind, NodeView,
    RepeatedView, RuleError, RuleHasher, Scalar, Sha256Hasher, SliceSink, TreeHash, UnknownVisitor,
    hash_bytes_value, hash_collection_root_with, hash_node, verify_stored_block_sha256,
    write_node_body,
};
use sha2::Digest as _;

struct SubNode<'a> {
    x: i32,
    y: &'a str,
}

impl NodeView<[u8; 32]> for SubNode<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        2
    }

    fn visit_fields<V: FieldVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.visit_scalar(1, Scalar::Int32(self.x))?;
        visitor.visit_string(2, self.y)?;
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

struct NonAscendingNode;

impl NodeView<[u8; 32]> for NonAscendingNode {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        2
    }

    fn visit_fields<V: FieldVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.visit_scalar(2, Scalar::Bool(true))?;
        visitor.visit_scalar(1, Scalar::Bool(false))?;
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

struct EmptyRepeated;
impl RepeatedView<[u8; 32]> for EmptyRepeated {
    fn len(&self) -> usize {
        0
    }
    fn visit_items<V: protoarc_rule::ValueVisitor<[u8; 32]>>(
        &self,
        _visitor: &mut V,
    ) -> Result<(), V::Error> {
        Ok(())
    }
}

struct EmptyMap;
impl MapView<[u8; 32]> for EmptyMap {
    fn len(&self) -> usize {
        0
    }
    fn visit_entries<V: protoarc_rule::MapEntryVisitor<[u8; 32]>>(
        &self,
        _visitor: &mut V,
    ) -> Result<(), V::Error> {
        Ok(())
    }
}

#[test]
fn no_alloc_sub_message_exact_46b_hash_input_and_31b_pab3() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let sub = SubNode {
        x: 7,
        y: "0123456789abcdef",
    };

    let mut body_buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut body_buf);
    write_node_body::<Sha256Hasher>(&sub, &cfg, &mut sink).unwrap();
    let body = sink.written();
    assert_eq!(body.len(), 27);

    let mut hash_input = [0u8; 64];
    let tag = NodeKind::Message.domain_tag();
    assert_eq!(tag.len(), 19);
    hash_input[..19].copy_from_slice(tag);
    hash_input[19..19 + 27].copy_from_slice(body);
    assert_eq!(19 + 27, 46);

    let mut stored = [0u8; 64];
    stored[..4].copy_from_slice(NodeKind::Message.block_magic());
    stored[4..4 + 27].copy_from_slice(body);
    assert_eq!(4 + 27, 31);

    let expected: [u8; 32] = [
        0x29, 0xc2, 0xe0, 0x65, 0x8b, 0x22, 0x18, 0x9c, 0x8d, 0xf3, 0xbd, 0x79, 0x2f, 0x5d, 0xa0,
        0xee, 0xf4, 0xf5, 0x5a, 0xaa, 0x6c, 0x3e, 0x0e, 0xf1, 0xcb, 0xbc, 0x22, 0xc4, 0x3b, 0x97,
        0x05, 0x85,
    ];
    let digest = hash_node::<Sha256Hasher>(&sub, &cfg).unwrap();
    assert_eq!(digest, expected);

    let raw_sha: [u8; 32] = sha2::Sha256::digest(&hash_input[..46]).into();
    assert_eq!(raw_sha, expected);

    assert_eq!(
        verify_stored_block_sha256(expected, &stored[..31]),
        Ok(NodeKind::Message)
    );
    let mut tampered = stored;
    tampered[10] ^= 1;
    assert_eq!(
        verify_stored_block_sha256(expected, &tampered[..31]),
        Err(RuleError::BlockDigestMismatch)
    );
}

#[test]
fn no_alloc_hash_rejects_non_ascending_and_runs_chunk_tree_and_collection() {
    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    assert_eq!(
        hash_node::<Sha256Hasher>(&NonAscendingNode, &cfg),
        Err(RuleError::NonAscendingFieldNumber { prev: 2, got: 1 })
    );

    // Chunk tree without alloc!
    let data = [0xABu8; 37];
    let h1 = hash_bytes_value::<Sha256Hasher>(&data, &cfg).unwrap();
    let h2 = hash_bytes_value::<Sha256Hasher>(&data[..36], &cfg).unwrap();
    assert_ne!(h1, h2);

    let empty_col = hash_collection_root_with::<Sha256Hasher>(0, None).unwrap();
    let one_col = hash_collection_root_with::<Sha256Hasher>(1, Some(h1)).unwrap();
    assert_ne!(empty_col, one_col);

    // Verify RuleHasher algorithm id constant.
    assert_eq!(Sha256Hasher::ALGORITHM_ID, AlgorithmId::SHA256);

    // Keep EmptyRepeated/EmptyMap exercised.
    assert_eq!(EmptyRepeated.len(), 0);
    assert_eq!(EmptyMap.len(), 0);
}

struct StringMap<'a>(&'a [(&'a str, i32)]);
impl MapView<[u8; 32]> for StringMap<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn visit_entries<V: protoarc_rule::MapEntryVisitor<[u8; 32]>>(
        &self,
        visitor: &mut V,
    ) -> Result<(), V::Error> {
        for &(k, v) in self.0 {
            visitor.begin_entry(MapKeyRef::String(k))?;
            visitor.visit_scalar(Scalar::Int32(v))?;
        }
        Ok(())
    }
}

struct StringMapNode<'a>(&'a [(&'a str, i32)]);
impl NodeView<[u8; 32]> for StringMapNode<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }
    fn field_count(&self) -> usize {
        1
    }
    fn visit_fields<V: FieldVisitor<[u8; 32]>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.visit_map(1, &StringMap(self.0))
    }
    fn unknown_count(&self) -> usize {
        0
    }
    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

#[test]
fn no_alloc_rejects_non_ascending_and_duplicate_string_map_keys() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    assert!(hash_node::<Sha256Hasher>(&StringMapNode(&[("a", 1), ("b", 2)]), &cfg).is_ok());
    assert_eq!(
        hash_node::<Sha256Hasher>(&StringMapNode(&[("b", 1), ("a", 2)]), &cfg),
        Err(RuleError::NonAscendingMapKey)
    );
    assert_eq!(
        hash_node::<Sha256Hasher>(&StringMapNode(&[("dup", 1), ("dup", 2)]), &cfg),
        Err(RuleError::NonAscendingMapKey)
    );
}

#[test]
fn no_alloc_string_map_64_byte_prefix_boundary() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let k63 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let k64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let k65 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
    assert_eq!(k63.len(), 63);
    assert_eq!(k64.len(), 64);
    assert_eq!(k65.len(), 65);

    assert!(hash_node::<Sha256Hasher>(&StringMapNode(&[(k63, 1), (k64, 2)]), &cfg).is_ok());
    assert!(hash_node::<Sha256Hasher>(&StringMapNode(&[(k64, 1), (k65, 2)]), &cfg).is_ok());
    assert_eq!(
        hash_node::<Sha256Hasher>(&StringMapNode(&[(k64, 1), (k64, 2)]), &cfg),
        Err(RuleError::NonAscendingMapKey)
    );
    assert_eq!(
        hash_node::<Sha256Hasher>(&StringMapNode(&[(k65, 1), (k64, 2)]), &cfg),
        Err(RuleError::NonAscendingMapKey)
    );
}

#[derive(Clone)]
struct Sha256TreeHasher(Sha256Hasher);

impl RuleHasher for Sha256TreeHasher {
    type Digest = TreeHash;
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;

    fn new() -> Self {
        Self(Sha256Hasher::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> TreeHash {
        TreeHash::sha256(self.0.finalize())
    }
}

#[derive(Clone)]
struct AltTreeHasher(Sha256Hasher);

impl RuleHasher for AltTreeHasher {
    type Digest = TreeHash;
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(2) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };

    fn new() -> Self {
        let mut h = Sha256Hasher::new();
        h.update(b"no-alloc-alt-2:");
        Self(h)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> TreeHash {
        TreeHash::with_algorithm_id(Self::ALGORITHM_ID, self.0.finalize())
    }
}

#[derive(Clone, Copy)]
enum DigestSlotKind {
    Message,
    Bytes,
    String,
}

#[derive(Clone, Copy)]
enum NoAllocShape {
    Singular(DigestSlotKind, TreeHash),
    Repeated(DigestSlotKind, TreeHash),
    Map(DigestSlotKind, TreeHash),
}

struct NoAllocRepeatedDigest(DigestSlotKind, TreeHash);
impl RepeatedView<TreeHash> for NoAllocRepeatedDigest {
    fn len(&self) -> usize {
        1
    }
    fn visit_items<V: protoarc_rule::ValueVisitor<TreeHash>>(
        &self,
        visitor: &mut V,
    ) -> Result<(), V::Error> {
        match self.0 {
            DigestSlotKind::Message => visitor.visit_message_digest(self.1),
            DigestSlotKind::Bytes => visitor.visit_bytes_digest(self.1),
            DigestSlotKind::String => visitor.visit_string_digest(self.1),
        }
    }
}

struct NoAllocMapDigest(DigestSlotKind, TreeHash);
impl MapView<TreeHash> for NoAllocMapDigest {
    fn len(&self) -> usize {
        1
    }
    fn visit_entries<V: protoarc_rule::MapEntryVisitor<TreeHash>>(
        &self,
        visitor: &mut V,
    ) -> Result<(), V::Error> {
        visitor.begin_entry(MapKeyRef::Uint(1))?;
        match self.0 {
            DigestSlotKind::Message => visitor.visit_message_digest(self.1),
            DigestSlotKind::Bytes => visitor.visit_bytes_digest(self.1),
            DigestSlotKind::String => visitor.visit_string_digest(self.1),
        }
    }
}

impl NodeView<TreeHash> for NoAllocShape {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }
    fn field_count(&self) -> usize {
        1
    }
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        match *self {
            Self::Singular(DigestSlotKind::Message, h) => visitor.visit_message_digest(1, h),
            Self::Singular(DigestSlotKind::Bytes, h) => visitor.visit_bytes_digest(1, h),
            Self::Singular(DigestSlotKind::String, h) => visitor.visit_string_digest(1, h),
            Self::Repeated(k, h) => visitor.visit_repeated(1, &NoAllocRepeatedDigest(k, h)),
            Self::Map(k, h) => visitor.visit_map(1, &NoAllocMapDigest(k, h)),
        }
    }
    fn unknown_count(&self) -> usize {
        0
    }
    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

#[test]
fn no_alloc_rejects_mismatched_child_tree_hash_in_hash_node_and_write_node_body() {
    let cfg = ChunkTreeConfig::new(64, 32, 4).unwrap();
    let sha_child = TreeHash::sha256([0xAA; 32]);
    let alt_child = TreeHash::with_algorithm_id(AlgorithmId::from_u8(2).unwrap(), [0xBB; 32]);

    for kind in [
        DigestSlotKind::Message,
        DigestSlotKind::Bytes,
        DigestSlotKind::String,
    ] {
        for make_bad_sha in [
            NoAllocShape::Singular(kind, alt_child),
            NoAllocShape::Repeated(kind, alt_child),
            NoAllocShape::Map(kind, alt_child),
        ] {
            assert_eq!(
                hash_node::<Sha256TreeHasher>(&make_bad_sha, &cfg),
                Err(RuleError::InvalidAlgorithmId(2))
            );
            let mut buf = [0u8; 128];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!(
                write_node_body::<Sha256TreeHasher>(&make_bad_sha, &cfg, &mut sink),
                Err(RuleError::InvalidAlgorithmId(2))
            );
        }

        for make_good_sha in [
            NoAllocShape::Singular(kind, sha_child),
            NoAllocShape::Repeated(kind, sha_child),
            NoAllocShape::Map(kind, sha_child),
        ] {
            assert!(hash_node::<Sha256TreeHasher>(&make_good_sha, &cfg).is_ok());
            let mut buf = [0u8; 128];
            let mut sink = SliceSink::new(&mut buf);
            assert!(write_node_body::<Sha256TreeHasher>(&make_good_sha, &cfg, &mut sink).is_ok());
        }

        for make_bad_alt in [
            NoAllocShape::Singular(kind, sha_child),
            NoAllocShape::Repeated(kind, sha_child),
            NoAllocShape::Map(kind, sha_child),
        ] {
            assert_eq!(
                hash_node::<AltTreeHasher>(&make_bad_alt, &cfg),
                Err(RuleError::InvalidAlgorithmId(1))
            );
            let mut buf = [0u8; 128];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!(
                write_node_body::<AltTreeHasher>(&make_bad_alt, &cfg, &mut sink),
                Err(RuleError::InvalidAlgorithmId(1))
            );
        }

        for make_good_alt in [
            NoAllocShape::Singular(kind, alt_child),
            NoAllocShape::Repeated(kind, alt_child),
            NoAllocShape::Map(kind, alt_child),
        ] {
            assert!(hash_node::<AltTreeHasher>(&make_good_alt, &cfg).is_ok());
            let mut buf = [0u8; 128];
            let mut sink = SliceSink::new(&mut buf);
            assert!(write_node_body::<AltTreeHasher>(&make_good_alt, &cfg, &mut sink).is_ok());
        }
    }
}
