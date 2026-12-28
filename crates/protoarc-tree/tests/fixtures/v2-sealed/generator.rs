// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Writes the format v2 migration fixture (run against the historical format-v2 revision only).
#![cfg(feature = "mmap-protected-slab")]

#[path = "migrate_v2/trees.rs"]
mod trees;

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use protoarc_rule::{HasherAlg, RuleHasherAlg, Sha256Alg};
use protoarc_tree::{BlockStore, MmapProtectedSlab, StoreError, TreeHash};

const OUT: &str = "/tmp/protoarc-v2-fixture";

struct Both<'a> {
    sealed: &'a MmapProtectedSlab,
    dump: Mutex<Vec<(TreeHash, bytes::Bytes)>>,
}

impl BlockStore for Both<'_> {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        self.sealed.get(hash)
    }
    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        let mut d = self.dump.lock().unwrap();
        if !d.iter().any(|(h, _)| *h == hash) {
            d.push((hash, bytes.clone()));
        }
        self.sealed.put(hash, bytes)
    }
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.sealed.contains(hash)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn write_v2_fixture() {
    let out = std::path::Path::new(OUT);
    let _ = std::fs::remove_dir_all(out);
    std::fs::create_dir_all(out).unwrap();
    let sealed = MmapProtectedSlab::open(out.join("store")).unwrap();
    let both = Both {
        sealed: &sealed,
        dump: Mutex::new(Vec::new()),
    };
    let sha = Sha256Alg::new();
    let alt = RuleHasherAlg::<trees::AltTestHasher>::new();
    let mut roots = String::new();
    for t in trees::fixture_trees() {
        let alg: &dyn HasherAlg = match t.alg {
            trees::Alg::Sha256 => &sha,
            trees::Alg::Alt => &alt,
        };
        let r = t.tree.dehydrate_with(&[alg], &both).unwrap();
        let root = r[&alg.algorithm_id()];
        let c = t.chunk_config;
        roots.push_str(&format!(
            "{} {} {} {} {} {}\n",
            t.name,
            t.alg.name(),
            c.inline_bytes_threshold,
            c.chunk_size,
            c.arity,
            hex(root.as_bytes())
        ));
    }
    sealed.flush().unwrap();
    std::fs::write(out.join("roots.txt"), roots).unwrap();
    let mut f = std::fs::File::create(out.join("blocks.bin")).unwrap();
    for (h, b) in both.dump.lock().unwrap().iter() {
        f.write_all(&[h.algorithm_id().as_u8()]).unwrap();
        f.write_all(h.as_bytes()).unwrap();
        f.write_all(&(b.len() as u64).to_le_bytes()).unwrap();
        f.write_all(b).unwrap();
    }
}
