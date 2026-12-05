use std::sync::Arc;

use buffa::{Message as BuffaMessage, MessageField};
use buffa_descriptor::generated::descriptor::FileDescriptorSet as BuffaFds;
use bytes::Bytes;
use protoarc::{FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, PathStep, Scalar, TreeHash};
use protoarc_rule::{ChunkTreeConfig, HasherAlg, RedactionMode};

use crate::ProtoArcCompiled;
use crate::buffa_gen::bench::v1::{Account, BlobBundle, Header, Snapshot, TreeNode, Tx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchShape {
    Wide,
    Deep,
    Blob,
}

impl BenchShape {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wide => "Wide",
            Self::Deep => "Deep",
            Self::Blob => "Blob",
        }
    }

    pub fn message_name(self) -> &'static str {
        match self {
            Self::Wide => "bench.v1.Snapshot",
            Self::Deep => "bench.v1.TreeNode",
            Self::Blob => "bench.v1.BlobBundle",
        }
    }
}

pub fn select_shapes(filter: Option<&str>) -> Vec<BenchShape> {
    let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return vec![BenchShape::Wide, BenchShape::Deep, BenchShape::Blob];
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|part| match part.to_ascii_lowercase().as_str() {
            "wide" => BenchShape::Wide,
            "deep" => BenchShape::Deep,
            "blob" => BenchShape::Blob,
            _ => panic!("unknown bench shape {part:?}; expected Wide, Deep, Blob"),
        })
        .collect()
}

pub struct BenchIters {
    pub decode: (usize, usize),
    pub get: (usize, usize),
    pub fork_1: (usize, usize),
    pub fork_64: (usize, usize),
    pub hash_cold: (usize, usize),
    pub hash_fork: (usize, usize),
    pub encode: (usize, usize),
}

pub struct SizeProfile {
    pub label: &'static str,
    pub wide: (usize, usize, usize, usize), // (txs, accounts, tx_payload, extra_data)
    pub deep: (u32, usize),                 // (depth, payload_bytes)
    pub blob: (usize, usize, usize, usize), // (meta, chunks, chunk_bytes, primary_bytes)
    pub iters: BenchIters,
}

pub const SIZE_PROFILES: &[SizeProfile] = &[
    SizeProfile {
        label: "S",
        wide: (4, 4, 128, 256),
        deep: (4, 64),
        blob: (4, 4, 256, 512),
        iters: BenchIters {
            decode: (5, 500),
            get: (10, 2000),
            fork_1: (10, 2000),
            fork_64: (5, 100),
            hash_cold: (5, 200),
            hash_fork: (10, 500),
            encode: (5, 500),
        },
    },
    SizeProfile {
        label: "M",
        wide: (64, 64, 512, 4 * 1024),
        deep: (7, 256),
        blob: (8, 4, 8 * 1024, 16 * 1024),
        iters: BenchIters {
            decode: (5, 100),
            get: (5, 500),
            fork_1: (5, 500),
            fork_64: (3, 25),
            hash_cold: (3, 50),
            hash_fork: (5, 100),
            encode: (5, 100),
        },
    },
    SizeProfile {
        label: "L",
        wide: (256, 256, 768, 32 * 1024),
        deep: (9, 512),
        blob: (16, 4, 32 * 1024, 128 * 1024),
        iters: BenchIters {
            decode: (3, 30),
            get: (5, 500),
            fork_1: (5, 200),
            fork_64: (2, 10),
            hash_cold: (2, 15),
            hash_fork: (3, 40),
            encode: (3, 30),
        },
    },
    SizeProfile {
        label: "XL",
        wide: (1024, 1024, 1536, 256 * 1024),
        deep: (11, 768),
        blob: (32, 8, 128 * 1024, 1024 * 1024),
        iters: BenchIters {
            decode: (1, 8),
            get: (5, 300),
            fork_1: (3, 100),
            fork_64: (1, 3),
            hash_cold: (1, 4),
            hash_fork: (2, 15),
            encode: (1, 8),
        },
    },
    SizeProfile {
        label: "XXL",
        wide: (4096, 4096, 3072, 2 * 1024 * 1024),
        deep: (13, 1536),
        blob: (64, 8, 1024 * 1024, 8 * 1024 * 1024),
        iters: BenchIters {
            decode: (1, 3),
            get: (3, 200),
            fork_1: (2, 40),
            fork_64: (1, 1),
            hash_cold: (1, 2),
            hash_fork: (1, 5),
            encode: (1, 3),
        },
    },
    SizeProfile {
        label: "XXXXL",
        wide: (8192, 8192, 4096, 32 * 1024 * 1024),
        deep: (14, 3584),
        blob: (64, 8, 4 * 1024 * 1024, 32 * 1024 * 1024),
        iters: BenchIters {
            decode: (1, 1),
            get: (3, 100),
            fork_1: (1, 10),
            fork_64: (0, 1),
            hash_cold: (0, 1),
            hash_fork: (1, 3),
            encode: (1, 1),
        },
    },
];

pub fn select_profiles(filter: Option<&str>) -> Vec<&'static SizeProfile> {
    let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return SIZE_PROFILES.iter().collect();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|part| {
            SIZE_PROFILES
                .iter()
                .find(|p| p.label.eq_ignore_ascii_case(part))
                .unwrap_or_else(|| {
                    panic!("unknown bench size {part:?}; expected S, M, L, XL, XXL, XXXXL")
                })
        })
        .collect()
}

pub fn profile_for(label: &str) -> &'static SizeProfile {
    select_profiles(Some(label)).into_iter().next().unwrap()
}

pub fn adjust_iters_for_shape(shape: BenchShape, base: &BenchIters) -> BenchIters {
    match shape {
        BenchShape::Wide => BenchIters { ..*base },
        BenchShape::Deep => BenchIters {
            get: (base.get.0.min(3), base.get.1.min(100)),
            fork_1: (base.fork_1.0.min(3), base.fork_1.1.min(100)),
            hash_fork: (base.hash_fork.0.min(2), base.hash_fork.1.min(40)),
            ..*base
        },
        BenchShape::Blob => BenchIters {
            get: (base.get.0.min(2), base.get.1.min(20)),
            ..*base
        },
    }
}

pub struct BenchWorkload {
    pub point_3: Vec<FieldPath>,
    pub batch_8: Vec<FieldPath>,
    pub diff: FieldDiff,
    pub chain_edit_path: FieldPath,
}

#[derive(Clone)]
pub enum SampleMessage {
    Wide(Snapshot),
    Deep(TreeNode),
    Blob(BlobBundle),
}

impl SampleMessage {
    pub fn encode_to_vec(&self) -> Vec<u8> {
        match self {
            Self::Wide(m) => m.encode_to_vec(),
            Self::Deep(m) => m.encode_to_vec(),
            Self::Blob(m) => m.encode_to_vec(),
        }
    }

    pub fn compiled_tree_hash_in(
        &self,
        alg: &dyn HasherAlg,
        cfg: &ChunkTreeConfig,
        mode: RedactionMode,
    ) -> TreeHash {
        match self {
            Self::Wide(m) => m.protoarc_tree_hash_in(alg, cfg, mode).unwrap(),
            Self::Deep(m) => m.protoarc_tree_hash_in(alg, cfg, mode).unwrap(),
            Self::Blob(m) => m.protoarc_tree_hash_in(alg, cfg, mode).unwrap(),
        }
    }
}

pub fn build_fixture(
    shape: BenchShape,
    profile: &SizeProfile,
) -> (SampleMessage, Vec<u8>, BenchWorkload) {
    let msg = match shape {
        BenchShape::Wide => {
            let (n_txs, n_accts, tx_pay, extra) = profile.wide;
            SampleMessage::Wide(sample_snapshot(n_txs, n_accts, tx_pay, extra))
        }
        BenchShape::Deep => {
            let (depth, payload_bytes) = profile.deep;
            SampleMessage::Deep(sample_deep_tree(depth, payload_bytes))
        }
        BenchShape::Blob => {
            let (n_meta, n_chunks, chunk_b, prim_b) = profile.blob;
            SampleMessage::Blob(sample_blob_bundle(n_meta, n_chunks, chunk_b, prim_b))
        }
    };
    let wire = msg.encode_to_vec();
    let workload = workload_for(shape, profile);
    (msg, wire, workload)
}

pub fn workload_for(shape: BenchShape, profile: &SizeProfile) -> BenchWorkload {
    match shape {
        BenchShape::Wide => {
            let (num_txs, num_accounts, _, _) = profile.wide;
            let p_height = FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]);
            let p_proposer = FieldPath::new(vec![PathStep::field(1), PathStep::field(7)]);
            let tx_idx = (num_txs / 4).min(num_txs - 1);
            let p_tx_payload = FieldPath::new(vec![PathStep::index(2, tx_idx), PathStep::field(4)]);
            let p_acct = |i: usize| {
                FieldPath::new(vec![
                    PathStep::key(3, MapKey::String(format!("acct_{i:04}"))),
                    PathStep::field(1),
                ])
            };
            BenchWorkload {
                point_3: vec![
                    p_height.clone(),
                    p_tx_payload.clone(),
                    p_acct(num_accounts / 2),
                ],
                batch_8: vec![
                    p_height.clone(),
                    p_proposer,
                    p_tx_payload,
                    p_acct(0),
                    p_acct(num_accounts / 4),
                    p_acct(num_accounts / 2),
                    p_acct((num_accounts * 3) / 4),
                    FieldPath::new(vec![PathStep::field(5)]),
                ],
                diff: FieldDiff::new(vec![FieldEdit::set(
                    p_height.clone(),
                    FieldValue::Scalar(Scalar::Uint64(1_000_001)),
                )]),
                chain_edit_path: p_height,
            }
        }
        BenchShape::Deep => {
            let hops = (profile.deep.0 - 1) as usize;
            let leaf_path = |bits: usize, field: u32| -> FieldPath {
                let mut steps: Vec<PathStep> = (0..hops)
                    .map(|h| PathStep::field(if (bits >> h) & 1 == 0 { 4 } else { 5 }))
                    .collect();
                steps.push(PathStep::field(field));
                FieldPath::new(steps)
            };
            let edit_path = leaf_path(0, 1);
            BenchWorkload {
                point_3: vec![
                    leaf_path(0, 1),
                    leaf_path(0b101, 2),
                    leaf_path(usize::MAX, 3),
                ],
                batch_8: (0..8).map(|i| leaf_path(i, 1)).collect(),
                diff: FieldDiff::new(vec![FieldEdit::set(
                    edit_path.clone(),
                    FieldValue::Scalar(Scalar::Uint64(1_000_001)),
                )]),
                chain_edit_path: edit_path,
            }
        }
        BenchShape::Blob => {
            let num_meta = profile.blob.0;
            let p_id = FieldPath::new(vec![PathStep::field(1)]);
            let p_meta = |i: usize| {
                FieldPath::new(vec![PathStep::key(3, MapKey::String(format!("k_{i:04}")))])
            };
            BenchWorkload {
                point_3: vec![p_id.clone(), p_meta(0), p_meta(num_meta / 2)],
                batch_8: vec![
                    p_id.clone(),
                    FieldPath::new(vec![PathStep::field(2)]),
                    p_meta(0),
                    p_meta(1),
                    p_meta(2),
                    p_meta(3),
                    p_meta(num_meta - 1),
                    FieldPath::new(vec![PathStep::index(4, 0)]),
                ],
                diff: FieldDiff::new(vec![FieldEdit::set(
                    p_id.clone(),
                    FieldValue::Scalar(Scalar::Uint64(1_000_001)),
                )]),
                chain_edit_path: p_id,
            }
        }
    }
}

pub fn build_snapshot_fds_bytes() -> Vec<u8> {
    include_bytes!(concat!(env!("OUT_DIR"), "/bench_snapshot.fds")).to_vec()
}

pub fn buffa_descriptor(full_name: &str) -> protoarc::ProtoSchema {
    let fds = BuffaFds::decode_from_slice(&build_snapshot_fds_bytes()).expect("decode buffa FDS");
    let pool = Arc::new(
        buffa_descriptor::DescriptorPool::new(fds).expect("build buffa DescriptorPool"),
    );
    protoarc::ProtoSchema::by_name(pool, full_name)
        .unwrap_or_else(|| panic!("{full_name} in buffa pool"))
}

pub fn prost_descriptor(full_name: &str) -> prost_reflect::MessageDescriptor {
    prost_reflect::DescriptorPool::decode(build_snapshot_fds_bytes().as_slice())
        .expect("build prost DescriptorPool")
        .get_message_by_name(full_name)
        .unwrap_or_else(|| panic!("{full_name} in prost pool"))
}

fn det_bytes(seed: u64, len: usize) -> Bytes {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&z.to_le_bytes()[..take]);
    }
    Bytes::from(out)
}

fn sample_snapshot(
    num_txs: usize,
    num_accounts: usize,
    tx_payload_bytes: usize,
    extra_data_bytes: usize,
) -> Snapshot {
    Snapshot {
        header: MessageField::some(Header {
            chain_id: 42,
            height: 1_000_000,
            block_hash: det_bytes(1, 32),
            parent_hash: det_bytes(2, 32),
            state_root: det_bytes(3, 32),
            timestamp: 1_795_800_000,
            proposer: "validator-alpha-01".into(),
            ..Default::default()
        }),
        txs: (0..num_txs)
            .map(|i| Tx {
                hash: det_bytes(100 + i as u64, 32),
                sender: format!("acct_{:04}", i % num_accounts.max(1)),
                amount: 100 + (i as u64) * 7,
                payload: det_bytes(10_000 + i as u64, tx_payload_bytes),
                ..Default::default()
            })
            .collect(),
        accounts: (0..num_accounts)
            .map(|i| {
                (
                    format!("acct_{i:04}"),
                    Account {
                        balance: 50_000 + (i as u64) * 1_000,
                        nonce: (i as u64) + 1,
                        code_hash: det_bytes(20_000 + i as u64, 32),
                        label: format!("Account #{i}"),
                        ..Default::default()
                    },
                )
            })
            .collect(),
        extra_data: det_bytes(99_999, extra_data_bytes),
        tag: "epoch-05-baseline".into(),
        ..Default::default()
    }
}

fn sample_deep_tree(depth: u32, payload_bytes: usize) -> TreeNode {
    fn build(rem_depth: u32, idx: u64, payload_bytes: usize) -> TreeNode {
        let (left, right) = if rem_depth > 1 {
            (
                MessageField::some(build(rem_depth - 1, idx * 2, payload_bytes)),
                MessageField::some(build(rem_depth - 1, idx * 2 + 1, payload_bytes)),
            )
        } else {
            (MessageField::none(), MessageField::none())
        };
        TreeNode {
            id: idx,
            label: format!("node-{idx}"),
            payload: det_bytes(idx + 500, payload_bytes),
            left,
            right,
            ..Default::default()
        }
    }
    build(depth, 1, payload_bytes)
}

fn sample_blob_bundle(
    num_meta: usize,
    num_chunks: usize,
    chunk_bytes: usize,
    primary_bytes: usize,
) -> BlobBundle {
    BlobBundle {
        id: 777,
        name: "bundle-alpha".into(),
        meta: (0..num_meta)
            .map(|i| (format!("k_{i:04}"), format!("val_{i:04}")))
            .collect(),
        chunks: (0..num_chunks)
            .map(|i| det_bytes(30_000 + i as u64, chunk_bytes))
            .collect(),
        primary: det_bytes(70_000, primary_bytes),
        ..Default::default()
    }
}
