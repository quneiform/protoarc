// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Format v2 → v3 migration re-roots a v2 store.
//!
//! The fixture in `fixtures/v2-sealed/` was written by an earlier format-v2 revision (the
//! last revision with format v2), from the trees in `migrate_v2/trees.rs`, by
//! `fixtures/v2-sealed/generator.rs` placed at `crates/protoarc-tree/tests/write_v2_fixture.rs`
//! and run with
//!
//! ```text
//! cargo test -p protoarc-tree --features mmap-protected-slab --test write_v2_fixture
//! ```
//!
//! It holds the `MmapProtectedSlab` slab directory (`store/slabs`), the same blocks as a flat dump
//! (`blocks.bin`: repeated `[algorithm u8][hash 32][len u64 LE][block]`) and `roots.txt`
//! (`name algorithm inline_threshold chunk_size arity v2_root`).
//!
//! For every fixture tree, the migrated root equals the root of building the same values
//! directly under format v3, every block of that direct build is in the migrated store with
//! the same bytes, and the old-root → new-root map names every root asked for.

#[path = "migrate_v2/trees.rs"]
mod trees;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use protoarc_rule::{Blake3Alg, HasherAlg, ProtoArcProfile, RuleError, RuleHasherAlg, Sha256Alg};
use protoarc_tree::{
    AlgorithmId, ArcError, BlockStore, ChunkTreeConfig, DecodeOptions, MemStore, MigrateError,
    ProfiledRoots, ProtoArc, RedactionMode, StoreError, TreeHash, migrate_v2_to_v3,
    migrate_v2_to_v3_profiled,
};

const ROOTS: &str = include_str!("fixtures/v2-sealed/roots.txt");
const BLOCKS: &[u8] = include_bytes!("fixtures/v2-sealed/blocks.bin");

struct Root {
    name: String,
    alg: trees::Alg,
    chunk_config: ChunkTreeConfig,
    v2: TreeHash,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha() -> &'static Sha256Alg {
    static SHA: Sha256Alg = Sha256Alg::new();
    &SHA
}

fn alt() -> &'static RuleHasherAlg<trees::AltTestHasher> {
    static ALT: RuleHasherAlg<trees::AltTestHasher> = RuleHasherAlg::new();
    &ALT
}

fn hasher(alg: trees::Alg) -> &'static dyn HasherAlg {
    match alg {
        trees::Alg::Sha256 => sha(),
        trees::Alg::Alt => alt(),
    }
}

fn roots() -> Vec<Root> {
    ROOTS
        .lines()
        .map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            let alg = trees::Alg::parse(f[1]);
            let n = |i: usize| f[i].parse::<usize>().unwrap();
            Root {
                name: f[0].to_owned(),
                alg,
                chunk_config: ChunkTreeConfig {
                    inline_bytes_threshold: n(2),
                    chunk_size: n(3),
                    arity: n(4),
                },
                v2: TreeHash::with_algorithm_id(
                    hasher(alg).algorithm_id(),
                    unhex(f[5]).try_into().unwrap(),
                ),
            }
        })
        .collect()
}

fn blocks_store() -> MemStore {
    let store = MemStore::new();
    let mut cur = BLOCKS;
    while !cur.is_empty() {
        let alg = AlgorithmId::from_u8(cur[0]).unwrap();
        let hash = TreeHash::with_algorithm_id(alg, cur[1..33].try_into().unwrap());
        let len = u64::from_le_bytes(cur[33..41].try_into().unwrap()) as usize;
        store
            .put(hash, bytes::Bytes::copy_from_slice(&cur[41..41 + len]))
            .unwrap();
        cur = &cur[41 + len..];
    }
    store
}

/// A store that records every block put into it.
#[derive(Default)]
struct Recording(Mutex<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for Recording {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.lock().unwrap().get(hash).cloned())
    }
    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.lock().unwrap().insert(hash, bytes);
        Ok(())
    }
}

/// Migrate every fixture root from `src` into `dst`, one call per (algorithm, configuration).
fn migrate_all(
    src: &(impl BlockStore + ?Sized),
    dst: &(impl BlockStore + ?Sized),
) -> BTreeMap<TreeHash, TreeHash> {
    let mut groups: BTreeMap<(String, usize, usize, usize), Vec<&Root>> = BTreeMap::new();
    let all = roots();
    for r in &all {
        let c = r.chunk_config;
        groups
            .entry((
                r.alg.name().to_owned(),
                c.inline_bytes_threshold,
                c.chunk_size,
                c.arity,
            ))
            .or_default()
            .push(r);
    }
    let mut map = BTreeMap::new();
    for group in groups.values() {
        let asked: Vec<TreeHash> = group.iter().map(|r| r.v2).collect();
        let got = migrate_v2_to_v3(
            src,
            dst,
            &asked,
            hasher(group[0].alg),
            group[0].chunk_config,
        )
        .unwrap_or_else(|e| panic!("migrating {:?}: {e}", group[0].name));
        assert_eq!(
            got.keys().copied().collect::<Vec<_>>(),
            {
                let mut a = asked.clone();
                a.sort();
                a.dedup();
                a
            },
            "the root map names exactly the roots asked for"
        );
        map.extend(got);
    }
    map
}

/// Every migrated root equals the direct v3 root, and `dst` holds every block of the direct
/// v3 build, byte for byte, and loads back to the same values.
fn assert_matches_direct_v3(map: &BTreeMap<TreeHash, TreeHash>, dst: &(impl BlockStore + ?Sized)) {
    let by_name: HashMap<String, Root> = roots().into_iter().map(|r| (r.name.clone(), r)).collect();
    let fixtures = trees::fixture_trees();
    assert_eq!(fixtures.len(), by_name.len());
    for t in fixtures {
        let r = &by_name[t.name];
        assert_eq!(r.alg, t.alg, "{}", t.name);
        assert_eq!(r.chunk_config, t.chunk_config, "{}", t.name);
        let alg = hasher(t.alg);
        let direct = Recording::default();
        let direct_root = t.tree.dehydrate_with(&[alg], &direct).unwrap()[&alg.algorithm_id()];
        let migrated = *map
            .get(&r.v2)
            .unwrap_or_else(|| panic!("{}: no new root for {}", t.name, r.v2));
        assert_eq!(
            migrated, direct_root,
            "{}: migrated root differs from direct v3",
            t.name
        );
        assert_ne!(migrated, r.v2, "{}", t.name);
        for (hash, bytes) in direct.0.lock().unwrap().iter() {
            let got = dst
                .get(hash)
                .unwrap()
                .unwrap_or_else(|| panic!("{}: block {hash} missing after migration", t.name));
            assert_eq!(&*got, &**bytes, "{}: block {hash} differs", t.name);
        }
        let loaded = ProtoArc::from_cold_with_alg_and_config(
            migrated,
            alg,
            dst,
            &DecodeOptions::untrusted(),
            t.chunk_config,
            RedactionMode::None,
        )
        .unwrap();
        assert_eq!(loaded.root_hash(alg).unwrap(), direct_root, "{}", t.name);
    }
}

#[test]
fn a_v2_block_dump_in_a_mem_store_migrates_to_the_direct_v3_roots() {
    let src = blocks_store();
    let dst = MemStore::new();
    let map = migrate_all(&src, &dst);
    assert_eq!(map.len(), roots().len());
    assert_matches_direct_v3(&map, &dst);
}

#[test]
fn migrating_into_the_source_store_and_again_gives_the_same_map() {
    let store = blocks_store();
    let first = migrate_all(&store, &store);
    assert_matches_direct_v3(&first, &store);
    // A second run over the same roots (the v2 blocks are still there) is a no-op map.
    let second = migrate_all(&store, &store);
    assert_eq!(first, second);
}

#[test]
fn the_spec_and_refusal_vectors_keep_their_pinned_v2_roots() {
    // The fixture's v2 roots of spec vector 2 and of v2_refused.rs's bucket are the pinned
    // format v2 digests those tests carried, so the fixture is format v2 as pinned.
    let by_name: HashMap<String, Root> = roots().into_iter().map(|r| (r.name.clone(), r)).collect();
    assert_eq!(
        by_name["spec-sub"].v2,
        TreeHash::sha256(
            unhex("29c2e0658b22189c8df3bd792f5da0eef4f55aaa6c3e0ef1cbbc22c43b970585")
                .try_into()
                .unwrap()
        )
    );
    assert_eq!(
        by_name["tree-v2-refused"].v2,
        TreeHash::sha256(
            unhex("036a291ecacea02f649c1ec8427268918de96ee590382145206fdf5006043529")
                .try_into()
                .unwrap()
        )
    );
}

#[test]
fn a_root_that_is_not_a_v2_node_block_is_refused() {
    let src = blocks_store();
    let dst = MemStore::new();
    let map = migrate_all(&src, &dst);
    let spec_sub = roots().into_iter().find(|r| r.name == "spec-sub").unwrap();
    let v3_root = map[&spec_sub.v2];
    // A v3 root (already migrated) is not a v2 block.
    let err = migrate_v2_to_v3(
        &dst,
        &MemStore::new(),
        &[v3_root],
        sha(),
        spec_sub.chunk_config,
    )
    .unwrap_err();
    assert!(
        matches!(err, MigrateError::NotV2 { hash } if hash == v3_root),
        "{err}"
    );
    // An absent root.
    let absent = TreeHash::sha256([9; 32]);
    let err = migrate_v2_to_v3(&src, &dst, &[absent], sha(), spec_sub.chunk_config).unwrap_err();
    assert!(
        matches!(err, MigrateError::MissingBlock(h) if h == absent),
        "{err}"
    );
    // A root under another algorithm than the one named.
    let alt_root = roots()
        .into_iter()
        .find(|r| r.alg == trees::Alg::Alt)
        .unwrap();
    let err =
        migrate_v2_to_v3(&src, &dst, &[alt_root.v2], sha(), alt_root.chunk_config).unwrap_err();
    assert!(
        matches!(err, MigrateError::AlgorithmMismatch { .. }),
        "{err}"
    );
}

#[test]
fn a_corrupt_v2_block_is_refused_by_its_v2_digest() {
    let src = blocks_store();
    let spec_sub = roots().into_iter().find(|r| r.name == "spec-sub").unwrap();
    let mut block = src.get(&spec_sub.v2).unwrap().unwrap().to_vec();
    let last = block.len() - 2;
    block[last] ^= 1;
    let bad = MemStore::new();
    bad.put(spec_sub.v2, bytes::Bytes::from(block)).unwrap();
    let err = migrate_v2_to_v3(
        &bad,
        &MemStore::new(),
        &[spec_sub.v2],
        sha(),
        spec_sub.chunk_config,
    )
    .unwrap_err();
    assert!(
        matches!(err, MigrateError::Corrupt { hash } if hash == spec_sub.v2),
        "{err}"
    );
}

#[test]
fn a_chunk_configuration_that_does_not_match_the_v2_tree_is_refused() {
    // tree-draft was built with an inline threshold of 256. Under a threshold of 2 its inline
    // string "rust" would be chunked, and under one of 30 000 its chunked 20 000-byte payload
    // would be inline: neither is the tree the v2 store holds.
    let src = blocks_store();
    let draft = roots()
        .into_iter()
        .find(|r| r.name == "tree-draft")
        .unwrap();
    for threshold in [2, 30_000] {
        let wrong = ChunkTreeConfig {
            inline_bytes_threshold: threshold,
            ..draft.chunk_config
        };
        let err = migrate_v2_to_v3(&src, &MemStore::new(), &[draft.v2], sha(), wrong).unwrap_err();
        assert!(
            matches!(err, MigrateError::ChunkConfig { .. }),
            "{threshold}: {err}"
        );
    }
}

#[test]
fn a_chunk_size_or_arity_that_does_not_match_the_v2_chunk_trees_is_refused() {
    // tree-draft was built with 256/4096/4: its 20 000-byte payload is five leaves (four of
    // 4096 bytes and one of 3616) under two nodes and a top node. Under another chunk size or
    // arity the same bytes have another layout, so naming one would rebuild another tree.
    let src = blocks_store();
    let draft = draft();
    let wrong = [
        (1024, 4),
        (8192, 4),
        (3616, 4),
        (4096, 2),
        (4096, 8),
        (4096, 5),
    ];
    for (chunk_size, arity) in wrong {
        let cfg = ChunkTreeConfig {
            chunk_size,
            arity,
            ..draft.chunk_config
        };
        let err = migrate_v2_to_v3(&src, &MemStore::new(), &[draft.v2], sha(), cfg).unwrap_err();
        assert!(
            matches!(err, MigrateError::ChunkConfig { .. }),
            "{chunk_size}/{arity}: {err}"
        );
    }
    // spec-all-types (8/4/2) holds chunk trees several levels deep.
    let all = roots()
        .into_iter()
        .find(|r| r.name == "spec-all-types")
        .unwrap();
    for (chunk_size, arity) in [(32, 2), (4, 4), (2, 2), (4, 3)] {
        let cfg = ChunkTreeConfig {
            chunk_size,
            arity,
            ..all.chunk_config
        };
        let err = migrate_v2_to_v3(&src, &MemStore::new(), &[all.v2], sha(), cfg).unwrap_err();
        assert!(
            matches!(err, MigrateError::ChunkConfig { .. }),
            "{chunk_size}/{arity}: {err}"
        );
    }
}

const TAG_V2_MESSAGE: &[u8] = b"protoarc:v2:message";
const TAG_V2_BYTES_ROOT: &[u8] = b"protoarc:v2:bytes";
const TAG_V2_BYTES_LEAF: &[u8] = b"protoarc:v2:bytes:leaf";
const TAG_V2_BYTES_NODE: &[u8] = b"protoarc:v2:bytes:node";

fn draft() -> Root {
    roots()
        .into_iter()
        .find(|r| r.name == "tree-draft")
        .unwrap()
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

fn sha_of(digest: &[u8]) -> TreeHash {
    TreeHash::sha256(digest.try_into().unwrap())
}

/// A v2 chunk leaf block and its hash.
fn v2_leaf(payload: &[u8]) -> (TreeHash, Vec<u8>) {
    let len = varint(payload.len() as u64);
    let hash = sha().hash_parts(&[TAG_V2_BYTES_LEAF, &len, payload]);
    let mut block = b"PABL".to_vec();
    block.extend_from_slice(&len);
    block.extend_from_slice(payload);
    (hash, block)
}

/// A v2 chunk node block and its hash.
fn v2_node(children: &[TreeHash]) -> (TreeHash, Vec<u8>) {
    let count = varint(children.len() as u64);
    let hash = sha().hash_chunk_node_raw(TAG_V2_BYTES_NODE, &count, children);
    let mut block = b"PABN".to_vec();
    block.extend_from_slice(&count);
    for c in children {
        block.extend_from_slice(c.as_bytes());
    }
    (hash, block)
}

/// A v2 `bytes` chunk root block and its hash.
fn v2_root(total_len: usize, inner: TreeHash) -> (TreeHash, Vec<u8>) {
    let len = varint(total_len as u64);
    let hash = sha().hash_parts(&[TAG_V2_BYTES_ROOT, &len, inner.as_bytes()]);
    let mut block = b"PABR".to_vec();
    block.extend_from_slice(&len);
    block.extend_from_slice(inner.as_bytes());
    (hash, block)
}

/// tree-draft's payload chunk tree: the root block's hash, total length and inner hash, and
/// the inner (top) node's children and the first child's children (leaves).
struct DraftChunks {
    root: TreeHash,
    total_len: usize,
    top: TreeHash,
    nodes: Vec<TreeHash>,
    leaves: Vec<TreeHash>,
}

fn children_of(block: &[u8]) -> Vec<TreeHash> {
    assert_eq!(&block[..4], b"PABN");
    // Child counts here are below 128, so the count is one byte.
    block[5..].chunks(32).map(sha_of).collect()
}

fn draft_chunks(src: &MemStore) -> DraftChunks {
    let draft = draft();
    let message = src.get(&draft.v2).unwrap().unwrap();
    // The one 32-byte window of the root message that names a PABR block.
    let root = (4..=message.len() - 32)
        .map(|i| sha_of(&message[i..i + 32]))
        .find(|h| src.get(h).unwrap().is_some_and(|b| b.starts_with(b"PABR")))
        .expect("tree-draft names its payload's chunk root");
    let block = src.get(&root).unwrap().unwrap();
    let mut cur = &block[4..];
    let mut total_len = 0usize;
    let mut shift = 0;
    loop {
        let b = cur[0];
        cur = &cur[1..];
        total_len |= ((b & 0x7f) as usize) << shift;
        shift += 7;
        if b < 0x80 {
            break;
        }
    }
    let top = sha_of(cur);
    let nodes = children_of(&src.get(&top).unwrap().unwrap());
    let leaves = children_of(&src.get(&nodes[0]).unwrap().unwrap());
    DraftChunks {
        root,
        total_len,
        top,
        nodes,
        leaves,
    }
}

/// The fixture blocks, each `(hash, block)` of `replace` put in place of (or beside) them.
fn store_with(replace: &[(TreeHash, Vec<u8>)]) -> MemStore {
    let src = blocks_store();
    let out = MemStore::new();
    let mut cur = BLOCKS;
    while !cur.is_empty() {
        let alg = AlgorithmId::from_u8(cur[0]).unwrap();
        let hash = TreeHash::with_algorithm_id(alg, cur[1..33].try_into().unwrap());
        let len = u64::from_le_bytes(cur[33..41].try_into().unwrap()) as usize;
        cur = &cur[41 + len..];
        let bytes = match replace.iter().find(|(h, _)| *h == hash) {
            Some((_, b)) => bytes::Bytes::copy_from_slice(b.as_slice()),
            None => src.get(&hash).unwrap().unwrap(),
        };
        out.put(hash, bytes).unwrap();
    }
    for (h, b) in replace {
        if !out.contains(h).unwrap() {
            out.put(*h, bytes::Bytes::copy_from_slice(b.as_slice()))
                .unwrap();
        }
    }
    out
}

/// tree-draft's root message with its payload chunk root replaced by `chunk_root`, written
/// into `store`; returns the new message's hash.
fn draft_with_payload(store: &MemStore, old: TreeHash, chunk_root: TreeHash) -> TreeHash {
    let draft = draft();
    let mut message = store.get(&draft.v2).unwrap().unwrap().to_vec();
    let at = (4..=message.len() - 32)
        .find(|&i| message[i..i + 32] == *old.as_bytes())
        .unwrap();
    message[at..at + 32].copy_from_slice(chunk_root.as_bytes());
    let hash = sha().hash_parts(&[TAG_V2_MESSAGE, &message[4..]]);
    store.put(hash, bytes::Bytes::from(message)).unwrap();
    hash
}

fn migrate_draft(store: &MemStore, root: TreeHash) -> MigrateError {
    migrate_v2_to_v3(
        store,
        &MemStore::new(),
        &[root],
        sha(),
        draft().chunk_config,
    )
    .unwrap_err()
}

/// Flip a payload byte of the block, keeping its length.
fn flipped(store: &MemStore, hash: TreeHash) -> Vec<u8> {
    let mut block = store.get(&hash).unwrap().unwrap().to_vec();
    let last = block.len() - 1;
    block[last] ^= 1;
    block
}

#[test]
fn a_corrupt_chunk_root_node_or_leaf_is_refused_by_its_v2_digest() {
    let src = blocks_store();
    let c = draft_chunks(&src);
    assert_eq!(c.total_len, 20_000);
    assert_eq!((c.nodes.len(), c.leaves.len()), (2, 4));
    for hash in [c.root, c.top, c.nodes[1], c.leaves[2]] {
        let bad = store_with(&[(hash, flipped(&src, hash))]);
        let err = migrate_draft(&bad, draft().v2);
        assert!(
            matches!(err, MigrateError::Corrupt { hash: h } if h == hash),
            "{hash}: {err}"
        );
    }
}

#[test]
fn a_malformed_or_foreign_block_inside_a_chunk_tree_is_refused() {
    let src = blocks_store();
    let c = draft_chunks(&src);
    let leaf = c.leaves[1];
    let node = c.nodes[0];
    let mut short_leaf = b"PABL".to_vec();
    short_leaf.extend_from_slice(&varint(4096));
    short_leaf.extend_from_slice(&[0; 10]);
    let mut empty_node = b"PABN".to_vec();
    empty_node.push(0);
    let mut uneven_node = b"PABN".to_vec();
    uneven_node.push(2);
    uneven_node.extend_from_slice(&[0; 32]);
    let malformed = [(leaf, short_leaf), (node, empty_node), (node, uneven_node)];
    for (hash, block) in malformed {
        let err = migrate_draft(&store_with(&[(hash, block)]), draft().v2);
        assert!(
            matches!(err, MigrateError::Malformed { hash: h, .. } if h == hash),
            "{hash}: {err}"
        );
    }
    // A message block, and a v3 chunk leaf, where a v2 chunk leaf belongs.
    let message = src.get(&draft().v2).unwrap().unwrap().to_vec();
    let mut v3_leaf = b"PA3L".to_vec();
    v3_leaf.extend_from_slice(&varint(4));
    v3_leaf.extend_from_slice(b"abcd");
    for block in [message, v3_leaf] {
        let err = migrate_draft(&store_with(&[(leaf, block)]), draft().v2);
        assert!(
            matches!(err, MigrateError::NotV2 { hash } if hash == leaf),
            "{err}"
        );
    }
    // A validly hashed root giving another length over the same chunks: the leaves are
    // not the layout of that length.
    for total_len in [19_999, 20_001, 4096 * 4] {
        let (root, block) = v2_root(total_len, c.top);
        let store = store_with(&[(root, block)]);
        let message = draft_with_payload(&store, c.root, root);
        let err = migrate_draft(&store, message);
        assert!(
            matches!(err, MigrateError::ChunkConfig { .. }),
            "{total_len}: {err}"
        );
    }
}

#[test]
fn a_chunk_dag_repeating_one_child_is_refused_before_it_is_read_out() {
    // Digests are public, so anyone can write valid v2 blocks where each node lists the same
    // child `arity` times, 40 levels up: 4^40 leaf reads if followed. The root gives the
    // length of one full leaf, so the layout is one leaf and the top node is refused
    // before anything below it is read.
    let (mut child, leaf_block) = v2_leaf(&[7; 4096]);
    let mut blocks = vec![(child, leaf_block)];
    for _ in 0..40 {
        let (hash, block) = v2_node(&[child; 4]);
        blocks.push((hash, block));
        child = hash;
    }
    let (root, root_block) = v2_root(4096, child);
    blocks.push((root, root_block));
    let store = store_with(&blocks);
    let message = draft_with_payload(&store, draft_chunks(&store).root, root);
    let err = migrate_draft(&store, message);
    assert!(
        matches!(err, MigrateError::ChunkConfig { hash, .. } if hash == child),
        "{err}"
    );
    // Under a root giving the length of 4^5 full leaves, the top five levels fit the layout,
    // and the walk stops at the first node found where a leaf belongs: six blocks read, not
    // 4^40.
    let (big, big_block) = v2_root(4096 * 4usize.pow(5), child);
    store.put(big, bytes::Bytes::from(big_block)).unwrap();
    let message = draft_with_payload(&store, draft_chunks(&store).root, big);
    let err = migrate_draft(&store, message);
    assert!(
        matches!(err, MigrateError::ChunkConfig { reason, .. } if reason.contains("kind")),
        "{err}"
    );
}

#[test]
fn migrate_v2_to_v3_profiled_populates_all_profile_algorithms_and_verifies_refusals() {
    let src = blocks_store();
    let dst = Arc::new(MemStore::new());
    let blake = Blake3Alg::new();
    let fixtures: HashMap<String, _> = trees::fixture_trees()
        .into_iter()
        .map(|t| (t.name.to_owned(), t))
        .collect();

    // Migrate every SHA-256 fixture root from the v2 store into a dual-algorithm [SHA256, BLAKE3]
    // profile, verifying both bare roots match direct v3 dehydration and encode/decode round-trips.
    let sha_roots: Vec<Root> = roots()
        .into_iter()
        .filter(|r| matches!(r.alg, trees::Alg::Sha256))
        .collect();
    assert!(!sha_roots.is_empty());

    let mut by_cfg: BTreeMap<(usize, usize, usize), Vec<&Root>> = BTreeMap::new();
    for r in &sha_roots {
        let c = r.chunk_config;
        by_cfg
            .entry((c.inline_bytes_threshold, c.chunk_size, c.arity))
            .or_default()
            .push(r);
    }

    for group in by_cfg.values() {
        let cfg = group[0].chunk_config;
        let profile_dual = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
        let v2_roots: Vec<TreeHash> = group.iter().map(|r| r.v2).collect();
        let migrated = migrate_v2_to_v3_profiled(&src, &*dst, &v2_roots, profile_dual).unwrap();
        assert_eq!(migrated.len(), v2_roots.len());

        for r in group {
            let profiled = &migrated[&r.v2];
            assert_eq!(profiled.profile(), profile_dual);
            assert_eq!(
                ProfiledRoots::decode(&profiled.encode()).unwrap(),
                *profiled
            );
            let t = &fixtures[&r.name];
            let direct = t
                .tree
                .dehydrate_with(&[sha(), &blake], &MemStore::new())
                .unwrap();
            assert_eq!(
                profiled.root_for(AlgorithmId::SHA256),
                Some(direct[&AlgorithmId::SHA256]),
                "{}",
                r.name
            );
            assert_eq!(
                profiled.root_for(AlgorithmId::BLAKE3),
                Some(direct[&AlgorithmId::BLAKE3]),
                "{}",
                r.name
            );

            // Both algorithms open cleanly from `dst` via StoreBackedTree.
            for alg in [AlgorithmId::SHA256, AlgorithmId::BLAKE3] {
                let backed = profiled
                    .open_store_backed(Arc::clone(&dst), alg, DecodeOptions::untrusted())
                    .unwrap();
                assert_eq!(backed.mode(), RedactionMode::None);
            }
        }

        // Single-root convenience method matches and also works for single-algorithm profile.
        let profile_single = ProtoArcProfile::sha256(RedactionMode::None, cfg).unwrap();
        let first = group[0];
        let single =
            ProfiledRoots::migrate_v2_to_v3(&src, &*dst, first.v2, profile_single).unwrap();
        assert_eq!(
            single.root_for(AlgorithmId::SHA256),
            migrated[&first.v2].root_for(AlgorithmId::SHA256)
        );
    }

    // Refusals: PLAIN_HASH profile, custom extension AlgorithmId in profile, custom v2 root.
    let first = &sha_roots[0];
    let ph_profile =
        ProtoArcProfile::sha256_blake3(RedactionMode::PlainHash, first.chunk_config).unwrap();
    assert_eq!(
        migrate_v2_to_v3_profiled(&src, &*dst, &[first.v2], ph_profile),
        Err(MigrateError::Build(ArcError::RedactionModeMismatch {
            expected: RedactionMode::None,
            found: RedactionMode::PlainHash,
        }))
    );

    let custom_alg = AlgorithmId::from_u8(200).unwrap();
    let custom_profile =
        ProtoArcProfile::new(&[custom_alg], RedactionMode::None, first.chunk_config).unwrap();
    assert_eq!(
        migrate_v2_to_v3_profiled(&src, &*dst, &[first.v2], custom_profile),
        Err(MigrateError::Build(ArcError::Rule(
            RuleError::InvalidAlgorithmId(200)
        )))
    );

    let custom_v2_root = TreeHash::with_algorithm_id(custom_alg, [0xAA; 32]);
    let valid_profile = ProtoArcProfile::sha256(RedactionMode::None, first.chunk_config).unwrap();
    assert_eq!(
        migrate_v2_to_v3_profiled(&src, &*dst, &[custom_v2_root], valid_profile),
        Err(MigrateError::Build(ArcError::Rule(
            RuleError::InvalidAlgorithmId(200)
        )))
    );
}

#[cfg(feature = "mmap-protected-slab")]
mod sealed {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use protoarc_tree::MmapProtectedSlab;

    use super::*;

    const SLAB_BIN: &[u8] = include_bytes!("fixtures/v2-sealed/store/slabs/0000000000000000.bin");
    const SLAB_IDX: &[u8] = include_bytes!("fixtures/v2-sealed/store/slabs/0000000000000000.idx");

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// A copy of the checked-in slab directory, removed on drop. `open` writes a lock file
    /// and seals new slabs into the directory, so the checked-in one is never opened.
    struct Copy(PathBuf);

    impl Copy {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "protoarc-migrate-v2-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let slabs = dir.join("slabs");
            std::fs::create_dir_all(&slabs).unwrap();
            std::fs::write(slabs.join("0000000000000000.bin"), SLAB_BIN).unwrap();
            std::fs::write(slabs.join("0000000000000000.idx"), SLAB_IDX).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Copy {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_sealed_slab_directory_holds_every_v2_root() {
        let dir = Copy::new();
        let store = MmapProtectedSlab::open(dir.path()).unwrap();
        for r in roots() {
            assert!(store.contains(&r.v2).unwrap(), "{}", r.name);
        }
    }

    #[test]
    fn a_sealed_v2_directory_migrates_in_place_to_the_direct_v3_roots() {
        let dir = Copy::new();
        let map = {
            let store = MmapProtectedSlab::open(dir.path()).unwrap();
            let map = migrate_all(&store, &store);
            assert_eq!(map.len(), roots().len());
            assert_matches_direct_v3(&map, &store);
            store.flush().unwrap();
            map
        };
        // The v3 blocks persisted: the directory opened again still holds them.
        let store = MmapProtectedSlab::open(dir.path()).unwrap();
        assert_matches_direct_v3(&map, &store);
    }

    #[test]
    fn a_sealed_v2_directory_migrates_into_a_separate_store() {
        let dir = Copy::new();
        let src = MmapProtectedSlab::open(dir.path()).unwrap();
        let dst = MemStore::new();
        let map = migrate_all(&src, &dst);
        assert_matches_direct_v3(&map, &dst);
        // Nothing was written into the source.
        assert_eq!(src.len().unwrap(), BLOCKS_IN_FIXTURE.with(|n| *n));
    }

    thread_local! {
        static BLOCKS_IN_FIXTURE: usize = super::blocks_store().len();
    }
}
