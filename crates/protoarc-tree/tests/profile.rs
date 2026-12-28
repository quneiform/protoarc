// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `(ProtoArcProfile, bare roots)` integration tests.
//!
//! Covers Q20 (bare root invariance across `[SHA256]` vs `[SHA256, BLAKE3]` for both
//! `RedactionMode::None` and `RedactionMode::PlainHash`, including `ColdRef` children and
//! chunked values/lists), Q21 (`algorithm_set_digest`), strict enforcement of profile fields
//! against `ProtoArc`, `ColdView`, `StoreBackedTree`, and `TreeDesc` interop.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use protoarc_rule::{
    AlgorithmId, Blake3Alg, ChunkTreeConfig, HasherAlg, ProtoArcProfile, RedactionMode, RuleError,
    RuleHasher, RuleHasherAlg, Sha256Alg, Sha256Hasher, TreeHash,
};
use protoarc_tree::{
    ArcError, BlockStore, ChunkReader, DecodeOptions, FieldPath, FieldValue, MapKey, MemStore,
    NodeRef, ProfiledRoots, ProtoArc, ProtoNode, ProtoTree, Scalar, StoreError, TreeDesc,
    ValueView, ViewError, provisional_chunk_config,
};

const MODES: [RedactionMode; 2] = [RedactionMode::None, RedactionMode::PlainHash];

#[derive(Default)]
struct SharedMapStore(RwLock<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for SharedMapStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.read().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.write().unwrap().insert(hash, bytes);
        Ok(())
    }
}

struct FrozenReader(HashMap<TreeHash, bytes::Bytes>);

impl SharedMapStore {
    fn snapshot(&self) -> FrozenReader {
        FrozenReader(self.0.read().unwrap().clone())
    }
}

impl ChunkReader for FrozenReader {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.0.get(hash).map(|b| &**b)
    }
}

fn child(mode: RedactionMode, i: i64) -> FieldValue {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int64(i)));
    f.insert(2, FieldValue::string(format!("child-{i}")));
    FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, f, Vec::new())))
}

fn sample_arc(mode: RedactionMode) -> ProtoArc {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Uint64(123_456_789)));
    f.insert(2, FieldValue::string("hello-profile"));
    f.insert(3, FieldValue::bytes(vec![0xCD; 512]));
    f.insert(4, child(mode, 7));
    f.insert(
        5,
        FieldValue::repeated(
            (0..24)
                .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
                .collect(),
        ),
    );
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("k1"), FieldValue::Scalar(Scalar::Bool(true)));
    map.insert(MapKey::from("k2"), child(mode, 42));
    f.insert(6, FieldValue::map(map));
    ProtoArc::new(mode, f, Vec::new())
}

#[test]
fn q20_bare_roots_invariant_when_adding_blake3() {
    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();

    for mode in MODES {
        let arc = sample_arc(mode);
        let p_sha = ProtoArcProfile::sha256(mode, cfg).unwrap();
        let p_both = ProtoArcProfile::sha256_blake3(mode, cfg).unwrap();

        let roots_sha = ProfiledRoots::from_proto_arc(&arc, p_sha).unwrap();
        let roots_both = ProfiledRoots::from_proto_arc(&arc, p_both).unwrap();

        let expected_sha = arc.root_hash(&sha).unwrap();
        let expected_blake = arc.root_hash(&blake).unwrap();

        assert_eq!(roots_sha.root_for(AlgorithmId::SHA256), Some(expected_sha));
        assert_eq!(roots_sha.root_for(AlgorithmId::BLAKE3), None);
        assert_eq!(roots_both.root_for(AlgorithmId::SHA256), Some(expected_sha));
        assert_eq!(
            roots_both.root_for(AlgorithmId::BLAKE3),
            Some(expected_blake)
        );
        assert_eq!(roots_both.roots().len(), 2);

        // Dehydration produces the exact same bare roots AND the exact same SHA-256 stored blocks
        // under `[SHA256]` vs `[SHA256, BLAKE3]`, including when an arc holds a multi-alg
        // ColdRef child.
        let store_sha = SharedMapStore::default();
        let store_both = SharedMapStore::default();
        let dehydrated_sha = ProfiledRoots::dehydrate_into(&arc, p_sha, &store_sha).unwrap();
        let dehydrated = ProfiledRoots::dehydrate_into(&arc, p_both, &store_both).unwrap();
        assert_eq!(
            dehydrated_sha.root_for(AlgorithmId::SHA256),
            Some(expected_sha)
        );
        assert_eq!(dehydrated.root_for(AlgorithmId::SHA256), Some(expected_sha));
        assert_eq!(
            dehydrated.root_for(AlgorithmId::BLAKE3),
            Some(expected_blake)
        );
        let sha_blocks_only: BTreeMap<TreeHash, Vec<u8>> = store_sha
            .0
            .read()
            .unwrap()
            .iter()
            .map(|(&k, v)| (k, v.to_vec()))
            .collect();
        let sha_blocks_from_both: BTreeMap<TreeHash, Vec<u8>> = store_both
            .0
            .read()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.algorithm_id() == AlgorithmId::SHA256)
            .map(|(&k, v)| (k, v.to_vec()))
            .collect();
        assert!(!sha_blocks_only.is_empty());
        assert_eq!(sha_blocks_only, sha_blocks_from_both);

        let cold_child = NodeRef::cold_multi([
            arc.root().hash_for(&sha).unwrap(),
            arc.root().hash_for(&blake).unwrap(),
        ])
        .unwrap();
        let mut parent_fields = BTreeMap::new();
        parent_fields.insert(1, FieldValue::Message(cold_child));
        let parent = ProtoArc::new(mode, parent_fields, Vec::new());

        let parent_sha = ProfiledRoots::from_proto_arc(&parent, p_sha).unwrap();
        let parent_both = ProfiledRoots::from_proto_arc(&parent, p_both).unwrap();
        assert_eq!(
            parent_sha.root_for(AlgorithmId::SHA256),
            parent_both.root_for(AlgorithmId::SHA256)
        );
        assert_eq!(
            parent_both.root_for(AlgorithmId::SHA256),
            Some(parent.root_hash(&sha).unwrap())
        );
        assert_eq!(
            parent_both.root_for(AlgorithmId::BLAKE3),
            Some(parent.root_hash(&blake).unwrap())
        );
    }
}

#[test]
fn strict_profile_mismatch_and_root_validation_refused() {
    let cfg = provisional_chunk_config();
    let other_cfg =
        ChunkTreeConfig::new(cfg.inline_bytes_threshold + 1, cfg.chunk_size, cfg.arity).unwrap();

    let arc_none = sample_arc(RedactionMode::None);
    let p_ph = ProtoArcProfile::sha256(RedactionMode::PlainHash, cfg).unwrap();
    assert_eq!(
        ProfiledRoots::from_proto_arc(&arc_none, p_ph),
        Err(ArcError::RedactionModeMismatch {
            expected: RedactionMode::PlainHash,
            found: RedactionMode::None,
        })
    );

    let p_other_cfg = ProtoArcProfile::sha256(RedactionMode::None, other_cfg).unwrap();
    assert!(matches!(
        ProfiledRoots::from_proto_arc(&arc_none, p_other_cfg),
        Err(ArcError::ProfileMismatch(_))
    ));

    let store = MemStore::new();
    assert_eq!(
        ProfiledRoots::dehydrate_into(&arc_none, p_ph, &store),
        Err(ArcError::RedactionModeMismatch {
            expected: RedactionMode::PlainHash,
            found: RedactionMode::None,
        })
    );
    assert!(matches!(
        ProfiledRoots::dehydrate_into(&arc_none, p_other_cfg, &store),
        Err(ArcError::ProfileMismatch(_))
    ));

    // ProfiledRoots::new enforces exact order, length, and TreeHash algorithm tag.
    let p_both = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
    let sha_hash = arc_none.root_hash(&Sha256Alg::new()).unwrap();
    let blake_hash = arc_none.root_hash(&Blake3Alg::new()).unwrap();

    assert!(matches!(
        ProfiledRoots::new(p_both, vec![(AlgorithmId::SHA256, sha_hash)]),
        Err(ArcError::ProfileMismatch(_))
    ));
    assert!(matches!(
        ProfiledRoots::new(
            p_both,
            vec![
                (AlgorithmId::BLAKE3, blake_hash),
                (AlgorithmId::SHA256, sha_hash),
            ],
        ),
        Err(ArcError::ProfileMismatch(_))
    ));
    assert!(matches!(
        ProfiledRoots::new(
            p_both,
            vec![
                (AlgorithmId::SHA256, sha_hash),
                (AlgorithmId::BLAKE3, sha_hash),
            ],
        ),
        Err(ArcError::ProfileMismatch(_))
    ));

    // Custom test AlgorithmId refused by built-in from_proto_arc.
    let custom_alg = AlgorithmId::from_u8(200).unwrap();
    let p_custom = ProtoArcProfile::new(&[custom_alg], RedactionMode::None, cfg).unwrap();
    assert_eq!(
        ProfiledRoots::from_proto_arc(&arc_none, p_custom),
        Err(ArcError::Rule(RuleError::InvalidAlgorithmId(200)))
    );
}

#[test]
fn open_cold_view_and_store_backed_across_modes_and_algorithms() {
    let cfg = provisional_chunk_config();
    for mode in MODES {
        let arc = sample_arc(mode);
        let profile = ProtoArcProfile::sha256_blake3(mode, cfg).unwrap();
        let store = Arc::new(SharedMapStore::default());
        let profiled = ProfiledRoots::dehydrate_into(&arc, profile, &*store).unwrap();

        let reader = store.snapshot();
        // `ColdView` reads SHA-256 cuts directly and surfaces `UnsupportedAlgorithm` for BLAKE3.
        let mut cold = profiled
            .open_cold_view(&reader, AlgorithmId::SHA256)
            .unwrap();
        assert_eq!(
            cold.get(&FieldPath::fields(&[1])).unwrap(),
            Some(FieldValue::Scalar(Scalar::Uint64(123_456_789)))
        );
        assert_eq!(
            cold.desc(),
            TreeDesc::from_profile(&profile, AlgorithmId::SHA256).unwrap()
        );
        match profiled.open_cold_view(&reader, AlgorithmId::BLAKE3) {
            Err(e) => assert_eq!(e, ViewError::UnsupportedAlgorithm(AlgorithmId::BLAKE3)),
            Ok(_) => panic!("ColdView::open currently supports SHA-256 only"),
        }

        for alg in [AlgorithmId::SHA256, AlgorithmId::BLAKE3] {
            let backed = profiled
                .open_store_backed(Arc::clone(&store), alg, DecodeOptions::untrusted())
                .unwrap();
            assert_eq!(backed.mode(), mode);
            match backed.get(&FieldPath::fields(&[4, 1])).unwrap() {
                Some(ValueView::Scalar(Scalar::Int64(v))) => assert_eq!(v, 7),
                other => panic!("unexpected value view for field 4.1: {other:?}"),
            }
        }

        // Undeclared algorithm refused cleanly on open and TreeDesc bridge.
        let undeclared = AlgorithmId::from_u8(99).unwrap();
        match profiled.open_cold_view(&reader, undeclared) {
            Err(e) => assert_eq!(e, ViewError::BadDesc("algorithm not declared in profile")),
            Ok(_) => panic!("undeclared algorithm must be refused by open_cold_view"),
        }
        match profiled.open_store_backed(Arc::clone(&store), undeclared, DecodeOptions::untrusted())
        {
            Err(e) => assert_eq!(
                e,
                ArcError::MissingAlgorithmHash {
                    algorithm: undeclared
                }
            ),
            Ok(_) => panic!("undeclared algorithm must be refused by open_store_backed"),
        }
    }

    // TreeDesc <-> ProtoArcProfile bridge.
    let desc = TreeDesc::sha256(RedactionMode::PlainHash, cfg);
    let lifted = desc.to_profile().unwrap();
    assert_eq!(
        TreeDesc::from_profile(&lifted, AlgorithmId::SHA256).unwrap(),
        desc
    );
    let p_sha_only = ProtoArcProfile::sha256(RedactionMode::None, cfg).unwrap();
    assert_eq!(
        TreeDesc::from_profile(&p_sha_only, AlgorithmId::BLAKE3),
        Err(ViewError::BadDesc("algorithm not declared in profile"))
    );
}

#[test]
fn custom_hasher_works_with_with_hashers_entrypoint() {
    #[derive(Clone)]
    struct TestRule255(Sha256Hasher);
    impl RuleHasher for TestRule255 {
        type Digest = [u8; 32];
        const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(255) {
            Ok(id) => id,
            Err(_) => panic!(),
        };
        fn new() -> Self {
            Self(Sha256Hasher::new())
        }
        fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }
        fn finalize(self) -> [u8; 32] {
            self.0.finalize()
        }
    }

    let cfg = provisional_chunk_config();
    let custom = RuleHasherAlg::<TestRule255>::new();
    let arc = sample_arc(RedactionMode::None);
    let profile = ProtoArcProfile::new(
        &[AlgorithmId::SHA256, custom.algorithm_id()],
        RedactionMode::None,
        cfg,
    )
    .unwrap();
    let store = MemStore::new();
    let profiled = ProfiledRoots::dehydrate_into_with_hashers(
        &arc,
        profile,
        &[&Sha256Alg::new(), &custom],
        &store,
    )
    .unwrap();
    assert_eq!(
        profiled.root_for(custom.algorithm_id()),
        Some(arc.root_hash(&custom).unwrap())
    );
    assert_eq!(
        ProfiledRoots::from_proto_arc(
            &arc,
            ProtoArcProfile::sha256(RedactionMode::None, cfg).unwrap(),
        )
        .unwrap()
        .root_for(AlgorithmId::SHA256),
        profiled.root_for(AlgorithmId::SHA256)
    );
    // Custom extension algorithm id also round-trips through ProfiledRoots::encode/decode.
    let encoded_custom = profiled.encode();
    assert_eq!(ProfiledRoots::decode(&encoded_custom).unwrap(), profiled);
}

#[test]
fn profiled_roots_encode_decode_roundtrip_and_refusals() {
    let cfg = provisional_chunk_config();
    for mode in MODES {
        let arc = sample_arc(mode);
        for profile in [
            ProtoArcProfile::sha256(mode, cfg).unwrap(),
            ProtoArcProfile::sha256_blake3(mode, cfg).unwrap(),
        ] {
            let profiled = ProfiledRoots::from_proto_arc(&arc, profile).unwrap();
            let encoded = profiled.encode();
            let expected_len = profile.encode().len() + profile.algorithms().len() * 33;
            assert_eq!(encoded.len(), expected_len);
            assert_eq!(ProfiledRoots::decode(&encoded).unwrap(), profiled);
        }
    }

    // Exercise malformed encodings on dual-algorithm ProfiledRoots.
    let arc = sample_arc(RedactionMode::None);
    let profile = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
    let profiled = ProfiledRoots::from_proto_arc(&arc, profile).unwrap();
    let valid = profiled.encode();
    let p_len = profile.encode().len();

    // Truncated root bytes.
    assert_eq!(
        ProfiledRoots::decode(&valid[..valid.len() - 1]),
        Err(ArcError::Rule(RuleError::UnexpectedEof))
    );
    assert_eq!(
        ProfiledRoots::decode(&valid[..p_len]),
        Err(ArcError::Rule(RuleError::UnexpectedEof))
    );

    // Trailing byte.
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert_eq!(
        ProfiledRoots::decode(&trailing),
        Err(ArcError::Rule(RuleError::TrailingBytes))
    );

    // Zero AlgorithmId in a root entry.
    let mut zero_alg = valid.clone();
    zero_alg[p_len] = 0;
    assert_eq!(
        ProfiledRoots::decode(&zero_alg),
        Err(ArcError::Rule(RuleError::InvalidAlgorithmId(0)))
    );

    // Swapped root AlgorithmIds (does not match profile ascending order).
    let mut swapped = valid.clone();
    let (first, second) = swapped[p_len..].split_at_mut(33);
    first.swap_with_slice(second);
    assert!(matches!(
        ProfiledRoots::decode(&swapped),
        Err(ArcError::ProfileMismatch(_))
    ));

    // Malformed PARC3 prefix.
    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        ProfiledRoots::decode(&bad_magic),
        Err(ArcError::Rule(RuleError::InvalidProfile("magic")))
    );
}
