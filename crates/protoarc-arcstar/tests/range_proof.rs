// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte-range proofs inside a bytes chunk tree, and updating the tree in place.

use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc_arcstar::{
    ChunkLevels, ProvenBytes, RangeProof, Refusal, range_proof_size, verify_range,
};
use protoarc_rule::{
    AlgorithmId, Blake3Alg, ChunkTreeConfig, HasherAlg, RuleError, Sha256Alg, Sha256Hasher,
    TreeHash, hash_bytes_chunk_tree_dyn, hash_bytes_value,
};

const LEN: usize = 100_003;
const ALG: Sha256Alg = Sha256Alg::new();

fn cfg(chunk_size: usize, arity: usize) -> ChunkTreeConfig {
    ChunkTreeConfig::new(0, chunk_size, arity).expect("config")
}

fn configs() -> [ChunkTreeConfig; 2] {
    [cfg(4096, 4), cfg(1024, 16)]
}

/// xorshift64 from a fixed seed.
fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

fn root_of(bytes: &[u8], cfg: &ChunkTreeConfig) -> TreeHash {
    hash_bytes_chunk_tree_dyn(&ALG, bytes, cfg).expect("root")
}

fn tree(bytes: &[u8], cfg: &ChunkTreeConfig) -> ChunkLevels {
    ChunkLevels::build(&ALG, bytes, cfg).expect("build")
}

fn verify(
    cfg: &ChunkTreeConfig,
    root: &TreeHash,
    proof: &RangeProof,
) -> Result<ProvenBytes, Refusal> {
    verify_range(&ALG, cfg, root, proof)
}

const RANGES: [core::ops::Range<u64>; 5] = [
    0..1,
    4095..4097,
    50_000..50_020,
    99_990..100_003,
    0..100_003,
];

#[test]
fn root_equals_protoarcs() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        assert_eq!(tree(&bytes, &cfg).root(), root_of(&bytes, &cfg));
        let blake3 = Blake3Alg::new();
        assert_eq!(
            ChunkLevels::build(&blake3, &bytes, &cfg).unwrap().root(),
            hash_bytes_chunk_tree_dyn(&blake3, &bytes, &cfg).unwrap()
        );
    }
    let invalid = ChunkTreeConfig {
        inline_bytes_threshold: 0,
        chunk_size: 0,
        arity: 4,
    };
    assert_eq!(
        ChunkLevels::build(&ALG, &bytes, &invalid).unwrap_err(),
        RuleError::InvalidChunkConfig
    );
}

#[test]
fn ranges_prove_and_verify() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        for range in RANGES {
            let proof = tree.prove(&ALG, &bytes, range.clone()).expect("prove");
            verify(&cfg, &root_of(&bytes, &cfg), &proof).expect("verify");
            let rule_proof = proof
                .to_protoarc_byte_range_proof(
                    &cfg,
                    protoarc_rule::ByteRange::bounded(range.start, range.end),
                )
                .expect("convert to protoarc_rule::ByteRangeProof");
            assert!(protoarc_rule::verify_byte_range_proof(
                root_of(&bytes, &cfg),
                &rule_proof,
                &cfg
            ));
            assert_eq!(
                rule_proof.extract_bytes().unwrap(),
                bytes[range.start as usize..range.end as usize]
            );
            let chunk_bytes: usize = proof.chunks.iter().map(Vec::len).sum();
            let siblings: usize = proof.levels.iter().map(Vec::len).sum();
            assert_eq!(range_proof_size(&proof), chunk_bytes + 40 * siblings + 16);
        }
    }
    let blake3 = Blake3Alg::new();
    let cfg = cfg(4096, 4);
    let tree = ChunkLevels::build(&blake3, &bytes, &cfg).unwrap();
    let proof = tree.prove(&blake3, &bytes, 50_000..50_020).unwrap();
    verify_range(&blake3, &cfg, &tree.root(), &proof).unwrap();
}

#[test]
fn proven_bytes_cover_the_range() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        for range in RANGES {
            let proof = tree.prove(&ALG, &bytes, range.clone()).unwrap();
            let proven = verify(&cfg, &tree.root(), &proof).unwrap();
            assert!(proven.at <= range.start);
            let from = (range.start - proven.at) as usize;
            let to = (range.end - proven.at) as usize;
            assert_eq!(
                proven.bytes[from..to],
                bytes[range.start as usize..range.end as usize]
            );
            // Whole chunks, and no more of them than the range touches.
            let size = cfg.chunk_size as u64;
            assert_eq!(proven.at, range.start / size * size);
            assert_eq!(
                proven.at + proven.bytes.len() as u64,
                (range.end.div_ceil(size) * size).min(LEN as u64)
            );
        }
    }
}

/// Every window of chunks, over every small number of chunks, full and short last chunk.
#[test]
fn every_window_of_small_trees_verifies() {
    for arity in [2, 3, 5, usize::MAX] {
        let cfg = cfg(2, arity);
        for len in 1..=40_usize {
            let bytes = pseudo_random(len);
            let tree = tree(&bytes, &cfg);
            assert_eq!(tree.root(), root_of(&bytes, &cfg));
            for start in 0..len {
                for end in start + 1..=len {
                    let proof = tree.prove(&ALG, &bytes, start as u64..end as u64).unwrap();
                    let proven = verify(&cfg, &tree.root(), &proof).unwrap();
                    let at = proven.at as usize;
                    assert_eq!(proven.bytes[start - at..end - at], bytes[start..end]);
                }
            }
        }
    }
}

#[test]
fn out_of_bounds_range_is_refused() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        assert_eq!(
            tree.prove(&ALG, &bytes, 100_000..100_004).unwrap_err().at,
            100_003
        );
        assert_eq!(tree.prove(&ALG, &bytes, 7..7).unwrap_err().at, 7);
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = 9..7;
        assert!(tree.prove(&ALG, &bytes, reversed).is_err());
        assert!(tree.prove(&ALG, &bytes, u64::MAX - 1..u64::MAX).is_err());
    }
    let cfg = cfg(4096, 4);
    assert!(tree(&[], &cfg).prove(&ALG, &[], 0..0).is_err());
    assert!(tree(&[], &cfg).prove(&ALG, &[], 0..1).is_err());
}

#[test]
fn prove_refuses_bytes_that_are_not_the_trees() {
    let bytes = pseudo_random(LEN);
    let cfg = cfg(4096, 4);
    let tree = tree(&bytes, &cfg);

    let mut changed = bytes.clone();
    changed[50_010] ^= 1;
    // The refusal is at the chunk that differs.
    assert_eq!(
        tree.prove(&ALG, &changed, 45_000..50_020).unwrap_err().at,
        12 * 4096
    );
    assert!(tree.prove(&ALG, &bytes[..LEN - 1], 0..1).is_err());
    changed.push(0);
    assert!(tree.prove(&ALG, &changed, 0..1).is_err());
}

#[test]
fn prove_refuses_another_algorithm() {
    let bytes = pseudo_random(LEN);
    let refusal = tree(&bytes, &cfg(4096, 4))
        .prove(&Blake3Alg::new(), &bytes, 50_000..50_020)
        .unwrap_err();
    assert_eq!(refusal.at, 0);
    assert!(refusal.why.contains("algorithm"), "{refusal:?}");
}

#[test]
fn any_tampering_fails() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        let root = tree.root();
        for range in RANGES {
            let good = tree.prove(&ALG, &bytes, range).unwrap();
            verify(&cfg, &root, &good).unwrap();

            for chunk in 0..good.chunks.len() {
                let mut bad = good.clone();
                bad.chunks[chunk][3] ^= 0x10;
                assert!(verify(&cfg, &root, &bad).is_err());
            }
            for level in 0..good.levels.len() {
                for sibling in 0..good.levels[level].len() {
                    let digest = good.levels[level][sibling].1;
                    let mut flipped = *digest.as_bytes();
                    flipped[31] ^= 1;
                    let mut bad = good.clone();
                    bad.levels[level][sibling].1 = TreeHash::sha256(flipped);
                    assert!(verify(&cfg, &root, &bad).is_err());
                    // The algorithm tag is not hashed into the parent, so it is compared.
                    bad.levels[level][sibling].1 =
                        TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, *digest.as_bytes());
                    assert!(verify(&cfg, &root, &bad).is_err());
                }
            }
            for total_len in [0, 1, good.total_len - 1, good.total_len + 1, 1 << 40] {
                let mut bad = good.clone();
                bad.total_len = total_len;
                assert!(verify(&cfg, &root, &bad).is_err());
            }
            for first_chunk in [good.first_chunk + 1, good.first_chunk.wrapping_sub(1)] {
                let mut bad = good.clone();
                bad.first_chunk = first_chunk;
                assert!(verify(&cfg, &root, &bad).is_err());
            }
        }
        let good = tree.prove(&ALG, &bytes, 0..1).unwrap();
        assert!(verify(&cfg, &TreeHash::ZERO, &good).is_err());
        assert!(verify_range(&Blake3Alg::new(), &cfg, &root, &good).is_err());
    }
}

#[test]
fn hostile_proofs_are_refused() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        let root = tree.root();
        let good = tree.prove(&ALG, &bytes, 50_000..50_020).unwrap();
        let refused = |what: &str, change: &dyn Fn(&mut RangeProof)| {
            let mut bad = good.clone();
            change(&mut bad);
            assert_ne!(bad, good, "{what} changes nothing");
            assert!(verify(&cfg, &root, &bad).is_err(), "{what}");
        };
        let extra = (0, TreeHash::ZERO);
        for level in 0..good.levels.len() {
            refused("extra sibling at the end", &|p| p.levels[level].push(extra));
            refused("extra sibling at the start", &|p| {
                p.levels[level].insert(0, extra)
            });
            if let Some(&last) = good.levels[level].last() {
                refused("repeated sibling", &|p| p.levels[level].push(last));
                refused("missing sibling", &|p| {
                    p.levels[level].pop();
                });
                refused("wrong sibling index", &|p| {
                    p.levels[level].last_mut().unwrap().0 ^= 1 << 63;
                });
            }
            if good.levels[level].len() > 1 {
                refused("reordered siblings", &|p| p.levels[level].reverse());
                refused("digests swapped under the right indices", &|p| {
                    let first = p.levels[level][0].1;
                    p.levels[level][0].1 = p.levels[level][1].1;
                    p.levels[level][1].1 = first;
                });
            }
        }
        refused("empty chunk list", &|p| p.chunks.clear());
        refused("extra chunk", &|p| p.chunks.push(p.chunks[0].clone()));
        refused("empty chunk appended", &|p| p.chunks.push(Vec::new()));
        refused("long chunk", &|p| p.chunks[0].push(0));
        refused("short chunk", &|p| {
            p.chunks[0].pop();
        });
        refused("extra empty level", &|p| p.levels.push(Vec::new()));
        refused("many extra levels", &|p| p.levels.resize(1000, Vec::new()));
        refused("missing level", &|p| {
            p.levels.pop();
        });
        refused("total_len = u64::MAX", &|p| p.total_len = u64::MAX);
        refused("first_chunk = u64::MAX", &|p| p.first_chunk = u64::MAX);
        refused("both at u64::MAX", &|p| {
            p.total_len = u64::MAX;
            p.first_chunk = u64::MAX;
        });

        let invalid = ChunkTreeConfig { arity: 0, ..cfg };
        assert!(verify(&invalid, &root, &good).is_err());
    }
}

/// Which check refuses, seen from [`Refusal::at`] and the reason. The range lies in chunk 12,
/// bytes 49_152..53_248.
#[test]
fn verifier_refusals_say_where() {
    let bytes = pseudo_random(LEN);
    let cfg = cfg(4096, 4);
    let tree = tree(&bytes, &cfg);
    let good = tree.prove(&ALG, &bytes, 50_000..50_020).unwrap();
    let at = 12 * 4096;
    let refused = |at: u64, why: &str, change: &dyn Fn(&mut RangeProof)| {
        let mut bad = good.clone();
        change(&mut bad);
        let refusal = verify(&cfg, &tree.root(), &bad).unwrap_err();
        assert_eq!(refusal.at, at, "{refusal:?}");
        assert!(refusal.why.contains(why), "{why}: {refusal:?}");
    };
    refused(0, "empty value", &|p| p.total_len = 0);
    refused(0, "no chunks", &|p| p.chunks.clear());
    refused(LEN as u64, "past the last", &|p| p.first_chunk = u64::MAX);
    refused(at + 4096, "chunk 13 holds", &|p| p.chunks.push(vec![0; 9]));
    refused(at, "levels of siblings", &|p| p.levels.push(Vec::new()));
    refused(at, "level 1 has 4 siblings", &|p| {
        p.levels[1].push((0, TreeHash::ZERO));
    });
    refused(at, "belongs", &|p| p.levels[0].reverse());
    refused(at, "algorithm", &|p| {
        let digest = &mut p.levels[0][0].1;
        *digest = TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, *digest.as_bytes());
    });
    refused(at, "lead to the root", &|p| p.chunks[0][0] ^= 1);
    // A verifier of another algorithm than the root's refuses before it looks at the proof.
    let refusal = verify_range(&Blake3Alg::new(), &cfg, &tree.root(), &good).unwrap_err();
    assert_eq!(refusal.at, 0);
    assert!(refusal.why.contains("algorithm"), "{refusal:?}");
}

/// With `first_chunk` 0 an empty window lies inside the tree, so only the check for an empty
/// chunk list refuses it.
#[test]
fn an_empty_chunk_list_from_the_first_chunk_is_refused() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        let mut proof = tree.prove(&ALG, &bytes, 0..1).unwrap();
        proof.chunks.clear();
        let refusal = verify(&cfg, &tree.root(), &proof).unwrap_err();
        assert_eq!(refusal.at, 0);
        assert!(refusal.why.contains("no chunks"), "{refusal:?}");
    }
}

/// A root that commits to 50 bytes over a leaf of 40. Every digest agrees with the proof, so
/// only the check of the chunk's length refuses it.
#[test]
fn a_chunk_of_another_length_than_the_shapes_is_refused() {
    let chunk = pseudo_random(40);
    let root = ALG.hash_chunk_root(false, 50, ALG.hash_chunk_leaf(false, &chunk));
    let proof = RangeProof {
        total_len: 50,
        first_chunk: 0,
        chunks: vec![chunk],
        levels: Vec::new(),
    };
    let refusal = verify(&cfg(64, 4), &root, &proof).unwrap_err();
    assert_eq!(refusal.at, 0);
    assert!(
        refusal.why.contains("holds 50 bytes, not 40"),
        "{refusal:?}"
    );
}

/// Why `verify_range` takes only a chunk tree's root: the hash of an inline 32-byte value is
/// also the root of a tree whose top digest is that value.
#[test]
fn an_inline_32_byte_value_can_pass_for_a_chunk_trees_root() {
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();
    let other = pseudo_random(32);
    let value = *ALG.hash_chunk_leaf(false, &other).as_bytes();
    assert_ne!(value[..], other[..]);

    let inline = TreeHash::sha256(hash_bytes_value::<Sha256Hasher>(&value, &cfg).unwrap());
    assert_eq!(inline, root_of(&other, &cfg));

    // Given that hash, the verifier accepts bytes that are not the value.
    let proof = tree(&other, &cfg).prove(&ALG, &other, 0..32).unwrap();
    assert_eq!(verify(&cfg, &inline, &proof).unwrap().bytes, other);
    // The value's own chunk-tree root does not have the problem.
    assert!(verify(&cfg, &root_of(&value, &cfg), &proof).is_err());
}

/// `total_len = u64::MAX` with the last chunk, one byte chunks and every count at its limit:
/// the refusal needs no memory or time in proportion to `total_len`.
#[test]
fn absurd_lengths_are_refused_from_the_proof_alone() {
    let proof = |first_chunk, chunk: usize, levels| RangeProof {
        total_len: u64::MAX,
        first_chunk,
        chunks: vec![vec![0; chunk]],
        levels: vec![Vec::new(); levels],
    };
    for first in [0, u64::MAX - 1, u64::MAX] {
        for levels in [0, 1, 63, 64, 65] {
            assert!(verify(&cfg(1, 2), &TreeHash::ZERO, &proof(first, 1, levels)).is_err());
            assert!(
                verify(
                    &cfg(1, usize::MAX),
                    &TreeHash::ZERO,
                    &proof(first, 1, levels)
                )
                .is_err()
            );
        }
    }
    // One chunk that is the whole value, so only its length can refuse it.
    let whole = proof(0, 1, 0);
    assert!(verify(&cfg(usize::MAX, 2), &TreeHash::ZERO, &whole).is_err());

    // A shape that fits u64::MAX exactly at every level reaches the root and fails there.
    let last = u64::MAX - 1;
    let mut fits = proof(last, 1, 0);
    let (mut index, mut count) = (last, u64::MAX);
    while count > 1 {
        fits.levels.push(if index % 2 == 1 {
            vec![(index - 1, TreeHash::ZERO)]
        } else {
            Vec::new()
        });
        index /= 2;
        count = count.div_ceil(2);
    }
    let refusal = verify(&cfg(1, 2), &TreeHash::ZERO, &fits).unwrap_err();
    assert!(refusal.why.contains("root"), "{refusal:?}");
}

#[test]
fn empty_input_has_protoarcs_root() {
    for cfg in configs() {
        let tree = tree(&[], &cfg);
        assert_eq!(tree.root(), root_of(&[], &cfg));
        // There is no byte to prove.
        let proof = RangeProof {
            total_len: 0,
            first_chunk: 0,
            chunks: vec![Vec::new()],
            levels: Vec::new(),
        };
        assert!(verify(&cfg, &tree.root(), &proof).is_err());
    }
}

/// SHA-256 that counts node hashes.
#[derive(Default)]
struct CountingAlg {
    nodes: AtomicUsize,
}

impl HasherAlg for CountingAlg {
    fn algorithm_id(&self) -> AlgorithmId {
        ALG.algorithm_id()
    }
    fn hash_parts(&self, parts: &[&[u8]]) -> TreeHash {
        ALG.hash_parts(parts)
    }
    fn hash_chunk_node_raw(&self, tag: &[u8], count: &[u8], children: &[TreeHash]) -> TreeHash {
        self.nodes.fetch_add(1, Ordering::Relaxed);
        ALG.hash_chunk_node_raw(tag, count, children)
    }
}

#[test]
fn update_equals_a_rebuild() {
    for cfg in configs() {
        let mut bytes = pseudo_random(LEN);
        let mut tree = tree(&bytes, &cfg);
        let count = LEN.div_ceil(cfg.chunk_size) as u64;
        let batches: [Vec<u64>; 6] = [
            vec![5],
            vec![count - 1],
            vec![1, 2, 3],
            vec![count - 1, 0, 9, 8],
            (0..count).collect(),
            vec![],
        ];
        for (round, batch) in batches.iter().enumerate() {
            let span = |index: u64| {
                let start = index as usize * cfg.chunk_size;
                start..(start + cfg.chunk_size).min(LEN)
            };
            for &index in batch {
                for byte in &mut bytes[span(index)] {
                    *byte = byte.wrapping_mul(3).wrapping_add(round as u8 + 1);
                }
            }
            let chunks: Batch = batch.iter().map(|&i| (i, &bytes[span(i)])).collect();
            tree.update(&ALG, &chunks).expect("update");

            assert_eq!(tree.root(), root_of(&bytes, &cfg), "batch {batch:?}");
            for range in RANGES {
                let proof = tree.prove(&ALG, &bytes, range).expect("prove after update");
                verify(&cfg, &tree.root(), &proof).expect("verify after update");
            }
        }
    }
    let cfg = cfg(4096, 4);
    let mut empty = tree(&[], &cfg);
    empty.update(&ALG, &[(0, &[])]).unwrap();
    assert_eq!(empty.root(), root_of(&[], &cfg));
}

#[test]
fn update_hashes_each_ancestor_once() {
    // 25 chunks under arity 4: levels of 25, 7, 2, 1.
    let bytes = pseudo_random(LEN);
    let mut tree = tree(&bytes, &cfg(4096, 4));
    let chunk = [7_u8; 4096];
    for (batch, nodes) in [
        (vec![0], 3),
        (vec![0, 1, 2, 3], 3),
        (vec![3, 4], 4),
        (vec![0, 23], 5),
        (vec![], 0),
    ] {
        let alg = CountingAlg::default();
        let chunks: Batch = batch.iter().map(|&i| (i, &chunk[..])).collect();
        tree.update(&alg, &chunks).unwrap();
        assert_eq!(alg.nodes.load(Ordering::Relaxed), nodes, "batch {batch:?}");
    }
}

/// What `update` takes: (chunk index, new bytes).
type Batch<'a> = Vec<(u64, &'a [u8])>;

#[test]
fn update_refuses_what_does_not_fit() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let mut tree = tree(&bytes, &cfg);
        let root = tree.root();
        let count = LEN.div_ceil(cfg.chunk_size) as u64;
        let last_len = LEN % cfg.chunk_size;
        let full = vec![1_u8; cfg.chunk_size + 1];
        let fits = &full[..cfg.chunk_size];
        let size = cfg.chunk_size as u64;
        let len = LEN as u64;
        let last = (count - 1) * size;
        // (what, where it is refused, a part of the reason, chunks)
        let cases: [(&str, u64, &str, Batch); 8] = [
            (
                "past the end",
                len,
                "past the last",
                vec![(0, fits), (count, fits)],
            ),
            (
                "index u64::MAX",
                len,
                "past the last",
                vec![(0, fits), (u64::MAX, fits)],
            ),
            (
                "duplicate",
                2 * size,
                "twice",
                vec![(2, fits), (0, fits), (2, fits)],
            ),
            ("short", size, "holds", vec![(0, fits), (1, &fits[1..])]),
            ("long", size, "holds", vec![(0, fits), (1, &full)]),
            ("empty", size, "holds", vec![(0, fits), (1, &[])]),
            (
                "full-size last chunk",
                last,
                "holds",
                vec![(0, fits), (count - 1, fits)],
            ),
            (
                "last chunk's length elsewhere",
                size,
                "holds",
                vec![(0, fits), (1, &full[..last_len])],
            ),
        ];
        for (what, at, why, chunks) in cases {
            let refusal = tree.update(&ALG, &chunks).unwrap_err();
            assert_eq!(refusal.at, at, "{what}: {refusal:?}");
            assert!(refusal.why.contains(why), "{what}: {refusal:?}");
            assert_eq!(tree.root(), root, "{what}");
        }
        assert!(tree.update(&Blake3Alg::new(), &[(0, fits)]).is_err());
        assert_eq!(tree.root(), root);
        // The levels below the root are unchanged too.
        for range in RANGES {
            let proof = tree.prove(&ALG, &bytes, range).unwrap();
            verify(&cfg, &root, &proof).unwrap();
        }
    }
}

#[test]
fn bidirectional_bridge_between_arcstar_range_proof_and_protoarc_rule_byte_range_proof() {
    let bytes = pseudo_random(LEN);
    for cfg in configs() {
        let tree = tree(&bytes, &cfg);
        let root = tree.root();
        for range in RANGES {
            let arcstar_proof = tree.prove(&ALG, &bytes, range.clone()).unwrap();
            let requested = protoarc_rule::ByteRange::bounded(range.start, range.end);
            let rule_proof = arcstar_proof
                .to_protoarc_byte_range_proof(&cfg, requested)
                .expect("to_protoarc_byte_range_proof");
            assert!(protoarc_rule::verify_byte_range_proof(
                root,
                &rule_proof,
                &cfg
            ));
            assert_eq!(
                rule_proof.extract_bytes().unwrap(),
                &bytes[range.start as usize..range.end as usize]
            );
            let roundtripped = RangeProof::from_protoarc_byte_range_proof(&rule_proof, &cfg)
                .expect("from_protoarc_byte_range_proof");
            assert_eq!(roundtripped, arcstar_proof);
            verify(&cfg, &root, &roundtripped).unwrap();
        }
    }
}
