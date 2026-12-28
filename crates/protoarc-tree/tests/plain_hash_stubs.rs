// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `PLAIN_HASH` stubs keep the root, hold no plaintext, and proofs carry
//! no sibling's plaintext; `NONE` refuses leaf stubs.
//!
//! (a) a property test over seeded generated trees: random sets of field entries, inline list
//! elements, single elements inside scalar chunk leaves, whole collection chunks and map
//! entries are replaced by stubs, and the root is unchanged under SHA-256 and BLAKE3.
//! (b) a stub holds the field number, kind and digest only; a planted 16-byte secret is in
//! neither the stub nor any stored block of the stubbed tree. (c) a `FieldProof` of one leaf
//! carries no sibling's plaintext and verifies. (d) mode `NONE` refuses leaf stubs by name and
//! Cold message references still work. (e) a hidden chunk survives a store round trip, told
//! apart from a lost block. (f) the unknown section stays plaintext, as SPEC §4.4 states.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use protoarc_rule::{DecodedValue, decode_node_block, hidden_chunk_key};
use protoarc_tree::{
    AlgorithmId, ArcError, Blake3Alg, BlockStore, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD,
    ChunkReader, ColdView, DecodeOptions, FieldDiff, FieldEdit, FieldKind, FieldKindTable,
    FieldKindTag, FieldPath, FieldValue, HasherAlg, MapKey, NodeRef, PathStep, ProofValue,
    ProtoArc, ProtoNode, ProtoTree, RedactionMode, RootedTree, Scalar, ScalarKind, Sha256Alg,
    StoreBackedTree, StoreError, Stub, StubKind, TreeDesc, TreeHash, UnknownField, ValueKind,
    ValueView, ViewError, WireType, encode_node_block_with, verify_proof,
};

const PH: RedactionMode = RedactionMode::PlainHash;
const SECRET: &[u8; 16] = b"PLANTED-SECRET-X";

// ── A seeded generator (splitmix64), so every failure names its seed ─────────────────

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below((hi - lo + 1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn scalar(rng: &mut Rng) -> FieldValue {
    FieldValue::Scalar(match rng.below(5) {
        0 => Scalar::Int64(rng.next() as i64),
        1 => Scalar::Uint32(rng.next() as u32),
        2 => Scalar::Bool(rng.chance(50)),
        3 => Scalar::Double(rng.next() as f64 / 3.0),
        _ => Scalar::Enum(rng.below(9) as i32),
    })
}

fn short_string(rng: &mut Rng) -> FieldValue {
    let n = rng.range(0, 24);
    FieldValue::string(
        (0..n)
            .map(|_| (b'a' + rng.below(26) as u8) as char)
            .collect::<String>(),
    )
}

fn element(rng: &mut Rng, kind: u64, depth: usize) -> FieldValue {
    match kind {
        0 => scalar(rng),
        1 => short_string(rng),
        _ => message(rng, (depth + 1).max(2)),
    }
}

fn message(rng: &mut Rng, depth: usize) -> FieldValue {
    FieldValue::Message(NodeRef::hot(ProtoNode::new(
        PH,
        fields(rng, depth),
        Vec::new(),
    )))
}

/// The fields of one generated node: scalars, short strings, large bytes, child messages,
/// inline lists, list collections and maps.
fn fields(rng: &mut Rng, depth: usize) -> BTreeMap<u32, FieldValue> {
    let mut out = BTreeMap::new();
    // Collections only at the top, nested messages two deep at most, to keep each tree to a
    // few hundred values.
    let count = if depth >= 2 {
        rng.range(1, 3)
    } else {
        rng.range(4, 9)
    };
    for n in 1..=count as u32 {
        let pick = match depth {
            0 => rng.below(8),
            1 => [0, 1, 2, 3, 4, 7][rng.below(6) as usize],
            _ => rng.below(3),
        };
        let v = match pick {
            0 => scalar(rng),
            1 => short_string(rng),
            2 => FieldValue::bytes(vec![rng.next() as u8; rng.range(300, 700)]),
            3 => message(rng, depth),
            4 => {
                let kind = rng.below(3);
                let len = rng.range(1, COLLECTION_THRESHOLD);
                FieldValue::repeated((0..len).map(|_| element(rng, kind, depth)).collect())
            }
            5 | 6 => {
                // Messages are rarer and shorter in collections to keep trees small.
                let kind = rng.below(3);
                let len = if kind == 2 {
                    rng.range(COLLECTION_THRESHOLD + 1, 24)
                } else {
                    rng.range(COLLECTION_THRESHOLD + 1, 80)
                };
                FieldValue::repeated((0..len).map(|_| element(rng, kind, depth)).collect())
            }
            _ => {
                let kind = rng.below(3);
                let len = rng.range(1, 6);
                FieldValue::map(
                    (0..len)
                        .map(|i| (MapKey::from(format!("k{i}")), element(rng, kind, depth)))
                        .collect(),
                )
            }
        };
        out.insert(n, v);
    }
    out
}

/// What a stub stands for, for the per-kind tally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Target {
    FieldEntry,
    InlineElement,
    ChunkElement,
    MessageElement,
    WholeChunk,
    MapEntry,
}

/// Every place in `node` a stub can go, with the path to it (and for a whole chunk, its
/// chunk index).
fn candidates(node: &ProtoNode, prefix: &[PathStep], out: &mut Vec<(Target, FieldPath, usize)>) {
    for (&n, v) in node.fields() {
        let mut path = prefix.to_vec();
        path.push(PathStep::field(n));
        out.push((Target::FieldEntry, FieldPath::new(path.clone()), 0));
        let indexed = |i: usize| {
            let mut p = prefix.to_vec();
            p.push(PathStep::index(n, i));
            p
        };
        match v {
            FieldValue::Message(NodeRef::Hot(child)) => candidates(child, &path, out),
            FieldValue::Repeated(items) => {
                let collection = items.len() > COLLECTION_THRESHOLD;
                for (i, item) in items.iter().enumerate() {
                    let target = match (collection, item) {
                        (_, FieldValue::Message(_)) => Target::MessageElement,
                        (true, _) => Target::ChunkElement,
                        (false, _) => Target::InlineElement,
                    };
                    out.push((target, FieldPath::new(indexed(i)), 0));
                    if let FieldValue::Message(NodeRef::Hot(child)) = item {
                        candidates(child, &indexed(i), out);
                    }
                }
                if collection && !matches!(items[0], FieldValue::Message(_)) {
                    for c in 0..items.len().div_ceil(COLLECTION_CHUNK_SIZE) {
                        out.push((Target::WholeChunk, FieldPath::new(path.clone()), c));
                    }
                }
            }
            FieldValue::Map(entries) => {
                for (k, item) in entries.iter() {
                    let mut p = prefix.to_vec();
                    p.push(PathStep::key(n, k.clone()));
                    out.push((Target::MapEntry, FieldPath::new(p.clone()), 0));
                    if let FieldValue::Message(NodeRef::Hot(child)) = item {
                        candidates(child, &p, out);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Deeper places first, so a stub of a value lands before a stub of what holds it; among
/// equal depths, elements and entries before whole chunks before whole fields.
fn order(t: &(Target, FieldPath, usize)) -> (std::cmp::Reverse<usize>, u8) {
    let rank = match t.0 {
        Target::InlineElement
        | Target::ChunkElement
        | Target::MessageElement
        | Target::MapEntry => 0,
        Target::WholeChunk => 1,
        Target::FieldEntry => 2,
    };
    (std::cmp::Reverse(t.1.steps().len()), rank)
}

#[test]
fn a_random_stub_sets_keep_the_root_under_sha256_and_blake3() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let mut tally: BTreeMap<Target, usize> = BTreeMap::new();
    for seed in 0..48u64 {
        let mut rng = Rng(seed);
        let arc = ProtoArc::new(PH, fields(&mut rng, 0), Vec::new());
        let roots = arc.roots(&algs).unwrap();
        let mut all = Vec::new();
        candidates(arc.root(), &[], &mut all);
        // Up to 40 places, picked at random.
        let mut chosen = Vec::new();
        while !all.is_empty() && chosen.len() < 40 {
            let i = rng.below(all.len() as u64) as usize;
            chosen.push(all.swap_remove(i));
        }
        chosen.sort_by_key(order);
        let mut stubbed = arc.clone();
        for (target, path, chunk) in &chosen {
            let next = match target {
                Target::WholeChunk => stubbed.stub_chunk(path, *chunk, &algs),
                _ => stubbed.stub(path, &algs),
            };
            match next {
                Ok(next) => {
                    stubbed = next;
                    *tally.entry(*target).or_default() += 1;
                    assert_eq!(
                        stubbed.roots(&algs).unwrap(),
                        roots,
                        "seed {seed}: the root moved after stubbing {target:?} {path:?} {chunk}"
                    );
                }
                // `order` stubs every value before anything holding it, so no target is ever
                // inside something already hidden: a HiddenValue here is a regression.
                Err(e) => panic!("seed {seed}: stub of {target:?} {path:?} {chunk}: {e}"),
            }
        }
        assert_eq!(stubbed.roots(&algs).unwrap(), roots, "seed {seed}");
        // The stubbed tree stores and reloads under both algorithms with the same roots.
        let store = Recorder::default();
        assert_eq!(
            stubbed.dehydrate_with(&algs, &store).unwrap(),
            roots,
            "seed {seed}"
        );
        for &alg in &algs {
            let id = alg.algorithm_id();
            let back = ProtoArc::from_cold_with_alg(
                roots[&id],
                alg,
                &store,
                &DecodeOptions::untrusted(),
                PH,
            )
            .unwrap();
            assert_eq!(back.root_hash(alg).unwrap(), roots[&id], "seed {seed}");
            // Every top-level field that is not itself hidden hydrates back (lists with hidden
            // chunks and stubbed elements included) to the same root.
            let mut warm = back;
            for (&n, v) in stubbed.root().fields() {
                if !matches!(v, FieldValue::Stub(_)) {
                    warm = warm
                        .hydrate_path_with_alg(
                            &FieldPath::fields(&[n]),
                            alg,
                            &store,
                            &DecodeOptions::untrusted(),
                        )
                        .unwrap_or_else(|e| panic!("seed {seed}: hydrate field {n}: {e}"));
                }
            }
            assert_eq!(warm.root_hash(alg).unwrap(), roots[&id], "seed {seed}");
        }
    }
    eprintln!("stubs applied over 48 seeds: {tally:?}");
    for target in [
        Target::FieldEntry,
        Target::InlineElement,
        Target::ChunkElement,
        Target::MessageElement,
        Target::WholeChunk,
        Target::MapEntry,
    ] {
        assert!(
            tally.get(&target).copied().unwrap_or(0) >= 10,
            "too few {target:?} stubs: {tally:?}"
        );
    }
}

// ── (b) what a stub holds ────────────────────────────────────────────────────────────

/// A store that keeps every block, so a test can read them all back.
#[derive(Default)]
struct Recorder(Mutex<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for Recorder {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.lock().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.lock().unwrap().insert(hash, bytes);
        Ok(())
    }
}

impl Recorder {
    /// A copy of every block held.
    fn copy(&self) -> Self {
        Self(Mutex::new(self.0.lock().unwrap().clone()))
    }

    fn remove(&self, hash: &TreeHash) {
        self.0.lock().unwrap().remove(hash);
    }

    fn holds(&self, needle: &[u8]) -> bool {
        self.0
            .lock()
            .unwrap()
            .values()
            .any(|b| b.windows(needle.len()).any(|w| w == needle))
    }
}

fn secret_string() -> FieldValue {
    FieldValue::string(std::str::from_utf8(SECRET).unwrap())
}

fn holds_secret(bytes: &[u8]) -> bool {
    bytes.windows(SECRET.len()).any(|w| w == SECRET)
}

/// A tree with the secret in every kind of place a stub can hide.
fn secret_tree() -> ProtoArc {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int64(424_242)));
    f.insert(2, secret_string());
    f.insert(3, FieldValue::bytes(SECRET));
    let mut big = vec![0x55u8; 1000];
    big[500..516].copy_from_slice(SECRET);
    f.insert(4, FieldValue::bytes(big));
    f.insert(
        5,
        FieldValue::repeated(vec![
            FieldValue::string("a"),
            secret_string(),
            FieldValue::string("b"),
        ]),
    );
    f.insert(
        6,
        FieldValue::repeated(
            (0..40)
                .map(|i| {
                    if i == 20 {
                        secret_string()
                    } else {
                        FieldValue::string(format!("s{i}"))
                    }
                })
                .collect(),
        ),
    );
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("plain"), FieldValue::string("x"));
    map.insert(MapKey::from("secret"), secret_string());
    f.insert(7, FieldValue::map(map));
    ProtoArc::new(PH, f, Vec::new())
}

#[test]
fn b_a_stub_holds_only_field_number_kind_and_digest_and_no_secret() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let tree = secret_tree();
    let roots = tree.roots(&algs).unwrap();

    // The control: the unstubbed tree's blocks hold the secret.
    let control = Recorder::default();
    tree.dehydrate(&control).unwrap();
    assert!(control.holds(SECRET));

    // A scalar's stub: in the stored block, the entry is `n || 0x11 || k || digest`.
    let one = tree.stub(&FieldPath::fields(&[1]), &algs).unwrap();
    let block = encode_node_block_with(&sha, one.root()).unwrap();
    let decoded = decode_node_block(&block, None).unwrap();
    let stub = tree.stub_of(&FieldPath::fields(&[1]), &algs).unwrap();
    assert_eq!(stub.kind(), StubKind::Value(FieldKindTag::Int64));
    assert_eq!(
        decoded.fields[&1],
        DecodedValue::Stub {
            kind: FieldKindTag::Int64,
            digest: *stub.get(AlgorithmId::SHA256).unwrap().as_bytes(),
        }
    );
    let mut entry = vec![1u8, 0x11, FieldKindTag::Int64 as u8];
    entry.extend_from_slice(stub.get(AlgorithmId::SHA256).unwrap().as_bytes());
    assert!(block.windows(entry.len()).any(|w| w == entry.as_slice()));

    // Chunked bytes use the same stub, by their chunk-tree digest.
    let big = tree.stub_of(&FieldPath::fields(&[4]), &algs).unwrap();
    assert_eq!(big.kind(), StubKind::Value(FieldKindTag::BytesTree));

    // Every place the secret sits: the stub's own bytes (as a FieldDiff carries it) and
    // every block of the stubbed tree are free of it.
    let places: Vec<(&str, FieldPath)> = vec![
        ("inline string field", FieldPath::fields(&[2])),
        ("inline bytes field", FieldPath::fields(&[3])),
        ("chunked bytes field", FieldPath::fields(&[4])),
        (
            "inline list element",
            FieldPath::new(vec![PathStep::index(5, 1)]),
        ),
        (
            "element inside a scalar chunk",
            FieldPath::new(vec![PathStep::index(6, 20)]),
        ),
        (
            "map entry",
            FieldPath::new(vec![PathStep::key(7, "secret")]),
        ),
    ];
    let mut hidden = tree.clone();
    for (name, path) in &places {
        let stub = tree.stub_of(path, &algs).unwrap();
        let stub_bytes = FieldDiff::new(vec![FieldEdit::set(path.clone(), FieldValue::Stub(stub))])
            .encode()
            .unwrap();
        assert!(
            !holds_secret(&stub_bytes),
            "{name}: the stub holds the secret"
        );
        hidden = hidden.stub(path, &algs).unwrap();
    }
    assert_eq!(hidden.roots(&algs).unwrap(), roots);
    let store = Recorder::default();
    hidden.dehydrate_with(&algs, &store).unwrap();
    assert!(
        !store.holds(SECRET),
        "a stored block of the stubbed tree holds the secret"
    );

    // A whole hidden chunk: one stub for the chunk, and no chunk block (only its marker).
    let chunk_hidden = tree
        .stub(&FieldPath::fields(&[2]), &algs)
        .unwrap()
        .stub(&FieldPath::fields(&[3]), &algs)
        .unwrap()
        .stub(&FieldPath::fields(&[4]), &algs)
        .unwrap()
        .stub(&FieldPath::new(vec![PathStep::index(5, 1)]), &algs)
        .unwrap()
        .stub(&FieldPath::new(vec![PathStep::key(7, "secret")]), &algs)
        .unwrap()
        .stub_chunk(&FieldPath::fields(&[6]), 1, &algs)
        .unwrap();
    assert_eq!(chunk_hidden.roots(&algs).unwrap(), roots);
    let Some(FieldValue::Repeated(items)) = chunk_hidden.get(&FieldPath::fields(&[6])).unwrap()
    else {
        panic!("a list");
    };
    assert_eq!(items.len(), 40, "a hidden chunk keeps the list's length");
    assert!(
        items[16..32]
            .iter()
            .all(|v| matches!(v, FieldValue::Stub(s) if s.kind() == StubKind::Chunk))
    );
    let store = Recorder::default();
    chunk_hidden.dehydrate_with(&algs, &store).unwrap();
    assert!(!store.holds(SECRET));
}

// ── (c) proofs carry no sibling's plaintext ─────────────────────────────────────────

/// The secret as `Debug` prints it inside a byte list.
fn secret_as_byte_list() -> String {
    SECRET[..8]
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// A tree whose every sibling of the proven leaves holds the secret: fields, an inline list,
/// map keys and values, a value chunk, a nested message, large bytes.
fn proof_tree() -> ProtoArc {
    let secret = std::str::from_utf8(SECRET).unwrap();
    let mut f = secret_tree().root().fields().clone();
    f.insert(8, FieldValue::Scalar(Scalar::Uint32(8)));
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("plain"), FieldValue::string("x"));
    map.insert(MapKey::from(secret), secret_string());
    map.insert(MapKey::from("z-secret-value"), secret_string());
    f.insert(7, FieldValue::map(map));
    let mut inner = BTreeMap::new();
    inner.insert(1, secret_string());
    inner.insert(2, FieldValue::Scalar(Scalar::Int32(-2)));
    inner.insert(3, FieldValue::bytes(SECRET));
    f.insert(
        9,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(PH, inner, Vec::new()))),
    );
    f.insert(
        10,
        FieldValue::repeated(vec![
            secret_string(),
            FieldValue::string("leaf"),
            secret_string(),
        ]),
    );
    ProtoArc::new(PH, f, Vec::new())
}

#[test]
fn c_a_field_proof_carries_no_sibling_plaintext_and_verifies() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let tree = proof_tree();
    let leaves = [
        FieldPath::fields(&[8]),
        FieldPath::fields(&[9, 2]),
        FieldPath::new(vec![PathStep::index(10, 1)]),
        FieldPath::new(vec![PathStep::index(6, 17)]),
        FieldPath::new(vec![PathStep::key(7, "plain")]),
    ];
    for leaf in &leaves {
        for alg in [&sha as &dyn HasherAlg, &blake] {
            let proof = tree.prove_with(leaf, alg).unwrap();
            let steps = format!("{:?}", proof.steps);
            assert!(
                !steps.contains(std::str::from_utf8(SECRET).unwrap())
                    && !steps.contains(&secret_as_byte_list()),
                "the proof of {leaf:?} carries a sibling's plaintext: {steps}"
            );
            assert!(
                verify_proof(tree.root_hash(alg).unwrap(), &proof, PH),
                "the proof of {leaf:?} does not verify under {}",
                alg.algorithm_id()
            );
            // A tampered sibling digest fails.
            let mut bad = proof.clone();
            let step = bad.steps.last_mut().unwrap();
            if let Some((_, v)) = step.sibling_fields.iter_mut().next() {
                *v = match v {
                    ProofValue::Stub { kind, digest } => ProofValue::Stub {
                        kind: *kind,
                        digest: TreeHash::with_algorithm_id(digest.algorithm_id(), [7; 32]),
                    },
                    ProofValue::MessageDigest(d) => ProofValue::MessageDigest(
                        TreeHash::with_algorithm_id(d.algorithm_id(), [7; 32]),
                    ),
                    other => panic!("a PLAIN_HASH sibling is a digest, not {other:?}"),
                };
                assert!(!verify_proof(tree.root_hash(alg).unwrap(), &bad, PH));
            }
        }
    }
    // The proven leaf itself does travel in the proof.
    let proof = tree.prove(&FieldPath::fields(&[8])).unwrap();
    assert_eq!(proof.value, ProofValue::Scalar(Scalar::Uint32(8)));
    // The same proof checked as mode NONE fails.
    assert!(!verify_proof(tree.tree_hash(), &proof, RedactionMode::None));
}

// ── (d) mode NONE refuses leaf stubs ───────────────────────────────────────────────

fn none_tree() -> ProtoArc {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int64(5)));
    f.insert(2, FieldValue::string("small"));
    f.insert(
        3,
        FieldValue::repeated(
            (0..4)
                .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
                .collect(),
        ),
    );
    f.insert(
        4,
        FieldValue::repeated(
            (0..40)
                .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
                .collect(),
        ),
    );
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("k"), FieldValue::Scalar(Scalar::Bool(true)));
    f.insert(5, FieldValue::map(map));
    let mut inner = BTreeMap::new();
    inner.insert(1, FieldValue::Scalar(Scalar::Int32(1)));
    f.insert(
        6,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            inner,
            Vec::new(),
        ))),
    );
    f.insert(7, FieldValue::bytes(vec![1u8; 1000]));
    ProtoArc::new(RedactionMode::None, f, Vec::new())
}

#[test]
fn d_none_refuses_leaf_stubs_and_cold_message_refs_still_work() {
    let sha = Sha256Alg::new();
    let algs: [&dyn HasherAlg; 1] = [&sha];
    let tree = none_tree();
    let refused = |field_number, kind| ArcError::StubRefused {
        mode: RedactionMode::None,
        field_number,
        kind,
    };
    for (path, field, kind) in [
        (FieldPath::fields(&[1]), 1, FieldKindTag::Int64),
        (FieldPath::fields(&[2]), 2, FieldKindTag::StringInline),
        (FieldPath::fields(&[3]), 3, FieldKindTag::Repeated),
        (
            FieldPath::new(vec![PathStep::index(3, 2)]),
            3,
            FieldKindTag::Int32,
        ),
        (
            FieldPath::new(vec![PathStep::index(4, 20)]),
            4,
            FieldKindTag::Int32,
        ),
        (
            FieldPath::new(vec![PathStep::key(5, "k")]),
            5,
            FieldKindTag::Bool,
        ),
        (FieldPath::fields(&[4]), 4, FieldKindTag::Collection),
    ] {
        assert_eq!(
            tree.stub_of(&path, &algs).err(),
            Some(refused(field, StubKind::Value(kind))),
            "{path:?}"
        );
        assert_eq!(
            tree.stub(&path, &algs).err(),
            Some(refused(field, StubKind::Value(kind)))
        );
    }
    assert_eq!(
        tree.stub_chunk(&FieldPath::fields(&[4]), 0, &algs).err(),
        Some(refused(4, StubKind::Chunk))
    );
    // A stub handed straight to a fork is refused the same way.
    assert_eq!(
        tree.fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::Stub(Stub::value(FieldKindTag::Int64, TreeHash::sha256([1; 32]))),
        )]))
        .err(),
        Some(refused(1, StubKind::Value(FieldKindTag::Int64)))
    );

    // A message and a large bytes value are digests in the body already: their stubs are
    // what the body holds, and the root does not move.
    let root = tree.tree_hash();
    let m = tree.stub(&FieldPath::fields(&[6]), &algs).unwrap();
    assert_eq!(m.tree_hash(), root);
    let b = tree.stub(&FieldPath::fields(&[7]), &algs).unwrap();
    assert_eq!(b.tree_hash(), root);

    // Cold message references are storage, not redaction: they work as before.
    let store = Recorder::default();
    tree.dehydrate(&store).unwrap();
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();
    assert!(matches!(
        cold.get(&FieldPath::fields(&[6])).unwrap(),
        Some(FieldValue::Message(NodeRef::Cold(_)))
    ));
    assert_eq!(cold.tree_hash(), root);
    let warm = cold
        .hydrate_path(&FieldPath::fields(&[6, 1]), &store)
        .unwrap();
    assert_eq!(
        warm.get(&FieldPath::fields(&[6, 1])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(1)))
    );
    assert_eq!(warm.tree_hash(), root);
    // A `select` that leaves the Cold message out needs no hydration (this was
    // `project` keeping it as a Cold reference).
    let mut kinds = FieldKindTable::new();
    let root_kind = kinds.root();
    kinds
        .field(
            root_kind,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int64)),
        )
        .unwrap();
    let selected = cold.select(&[FieldPath::fields(&[1])], &kinds).unwrap();
    assert!(selected.get(&FieldPath::fields(&[6])).unwrap().is_none());
}

// ── (e) a hidden chunk survives a store round trip ──────────────────────────────────

/// Lends a recorder's blocks to a `ColdView` (leaking one copy per read for a borrowed slice).
struct Lender<'a>(&'a Recorder);

impl ChunkReader for Lender<'_> {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.0
            .get(hash)
            .unwrap()
            .map(|b| &*Box::leak(b.to_vec().into_boxed_slice()))
    }
}

#[test]
fn e_a_hidden_chunk_survives_a_store_round_trip() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let hidden = secret_tree()
        .stub_chunk(&FieldPath::fields(&[6]), 1, &algs)
        .unwrap();
    let roots = hidden.roots(&algs).unwrap();
    let store = Arc::new(Recorder::default());
    assert_eq!(hidden.dehydrate_with(&algs, &*store).unwrap(), roots);
    let untrusted = DecodeOptions::untrusted();
    let list = FieldPath::fields(&[6]);
    let visible = FieldPath::new(vec![PathStep::index(6, 33)]);
    let in_hidden = FieldPath::new(vec![PathStep::index(6, 20)]);
    for &alg in &algs {
        let id = alg.algorithm_id();
        let cold = ProtoArc::from_cold_with_alg(roots[&id], alg, &*store, &untrusted, PH).unwrap();
        // Hydrating any element loads the whole list: the visible chunks come back as values,
        // the hidden one as its chunk stub, and the root is unchanged.
        let warm = cold
            .hydrate_path_with_alg(&visible, alg, &*store, &untrusted)
            .unwrap();
        assert_eq!(
            warm.get(&visible).unwrap(),
            Some(&FieldValue::string("s33"))
        );
        let Some(FieldValue::Stub(stub)) = warm.get(&in_hidden).unwrap().cloned() else {
            panic!("{id}: the hidden chunk does not come back as a stub");
        };
        assert_eq!(stub.kind(), StubKind::Chunk);
        let leaf = stub.get(id).unwrap();
        let Some(FieldValue::Repeated(items)) = warm.get(&list).unwrap() else {
            panic!("a list");
        };
        assert_eq!(items.len(), 40);
        assert_eq!(items[15], FieldValue::string("s15"));
        assert!(
            items[16..32]
                .iter()
                .all(|v| v == &FieldValue::Stub(stub.clone()))
        );
        assert_eq!(items[32], FieldValue::string("s32"));
        assert_eq!(warm.root_hash(alg).unwrap(), roots[&id]);

        // The marker is what tells hidden from lost: without it the chunk is a missing block.
        let lost = lost_without(&store, alg, leaf);
        assert_eq!(
            ProtoArc::from_cold_with_alg(roots[&id], alg, &lost, &untrusted, PH)
                .unwrap()
                .hydrate_path_with_alg(&visible, alg, &lost, &untrusted)
                .err(),
            Some(ArcError::MissingBlock(leaf))
        );
    }

    // A StoreBackedTree reads through the hidden chunk the same way.
    let sha_root = roots[&AlgorithmId::SHA256];
    let tree = StoreBackedTree::new(
        sha_root,
        Arc::clone(&store),
        untrusted,
        *hidden.root().chunk_config(),
        PH,
    );
    assert_eq!(
        tree.get(&visible).unwrap(),
        Some(ValueView::String("s33".into()))
    );
    let sha_leaf = match tree.get(&in_hidden).unwrap() {
        Some(ValueView::Stub {
            kind: StubKind::Chunk,
            digest,
        }) => digest,
        other => panic!("not a chunk stub: {other:?}"),
    };
    assert_eq!(tree.root_hash(&sha).unwrap(), sha_root);
    // A root under the other algorithm needs the hidden chunk's other digest, which the store
    // does not hold (SPEC §4.4): an error, and not a missing block.
    let other = tree.root_hash(&blake);
    assert!(
        other.is_err() && !matches!(other, Err(ArcError::MissingBlock(_))),
        "{other:?}"
    );

    // So does a ColdView, and without the marker it names the missing chunk.
    let reader = Lender(&store);
    let mut view = ColdView::open(
        &reader,
        sha_root,
        TreeDesc::sha256(PH, *hidden.root().chunk_config()),
    )
    .unwrap();
    assert_eq!(view.get(&visible).unwrap(), Some(FieldValue::string("s33")));
    assert!(matches!(
        view.get(&in_hidden).unwrap(),
        Some(FieldValue::Stub(s)) if s.kind() == StubKind::Chunk
            && s.get(AlgorithmId::SHA256) == Some(sha_leaf)
    ));
    let lost = lost_without(&store, &sha, sha_leaf);
    let lost_reader = Lender(&lost);
    let mut lost_view = ColdView::open(
        &lost_reader,
        sha_root,
        TreeDesc::sha256(PH, *hidden.root().chunk_config()),
    )
    .unwrap();
    assert_eq!(
        lost_view.get(&in_hidden).err(),
        Some(ViewError::MissingChunk(sha_leaf))
    );
}

/// A copy of `store` without the hidden chunk marker of `leaf`.
fn lost_without(store: &Recorder, alg: &dyn HasherAlg, leaf: TreeHash) -> Recorder {
    let lost = store.copy();
    let key = hidden_chunk_key(alg, &leaf);
    assert!(lost.get(&key).unwrap().is_some(), "no marker for {leaf}");
    lost.remove(&key);
    lost
}

// ── (f) the unknown section stays plaintext ─────────────────────────────────────────

/// SPEC §4.4: the unknown section has no digest form and no stub, so under `PLAIN_HASH` it is
/// carried as stored, in the blocks and in every proof step at its level. This pins that
/// stated limit, so a change to it is a visible change to the format.
#[test]
fn f_the_unknown_section_stays_plaintext_as_spec_says() {
    let sha = Sha256Alg::new();
    let algs: [&dyn HasherAlg; 1] = [&sha];
    let mut raw = vec![SECRET.len() as u8];
    raw.extend_from_slice(SECRET);
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int64(1)));
    f.insert(2, secret_string());
    let tree = ProtoArc::new(
        PH,
        f,
        vec![UnknownField::new(99, WireType::LengthDelimited, raw)],
    );
    let hidden = tree.stub(&FieldPath::fields(&[2]), &algs).unwrap();
    let proof = hidden.prove(&FieldPath::fields(&[1])).unwrap();
    assert!(verify_proof(hidden.tree_hash(), &proof, PH));
    assert!(
        proof.steps[0]
            .unknown
            .iter()
            .any(|u| holds_secret(&u.raw_bytes)),
        "the proof step carries the unknown section as stored"
    );
    let store = Recorder::default();
    hidden.dehydrate(&store).unwrap();
    assert!(
        store.holds(SECRET),
        "the stored block holds the unknown section"
    );
}
