// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-ABI convergence and typed copy-on-write structural sharing over foreign C structs.
//!
//! Decodes two foreign binary representations of `NodeState` (`proto/cstruct.proto`):
//! 1. An actual `#[repr(C)]` C struct laid out in memory by the host compiler (56 B on LP64 LE).
//! 2. A raw 52 B 32-bit big-endian wire capture (4-byte int64 alignment, zero padding).
//!
//! Both decode via `from_layout` into identical canonical `ProtoArc` trees (0 extra blocks stored
//! for the second ABI), lift cleanly into `protoarc-codegen`'s typed `NodeStateMerkle`, and fork
//! 256 speculative snapshots via `edit_sub_metrics` while keeping `Header` and `NetConfig` 100%
//! `Arc`-shared.
//!
//! Run:
//!   cargo run -p protoarc-arcstar-examples --example c_struct_cross_abi_sharing

use std::mem::size_of;
use std::sync::Arc;

use protoarc::layout::{LayoutScheme, from_layout};
use protoarc::{
    CountingBlockStore, FieldPath, FieldValue, MemStore, NodeRef, ProtoArc, RedactionMode,
    Sha256Alg, verify_proof,
};
use protoarc_arcstar_examples::pool;
use protoarc_arcstar_examples::protoarc_compiled_flat::MetricsEdit;
use protoarc_arcstar_examples::protoarc_compiled_merkle::NodeStateMerkle;

#[repr(C)]
struct CHeader {
    magic: u32,
    version: u16,
    flags: u16,
}

#[repr(C)]
struct CNetConfig {
    mtu: u32,
    // Explicit LP64 alignment padding (not declared in `cstruct.proto`; `protoarc-layout`
    // computes the 4-byte alignment gap automatically from `LayoutScheme::x86_64()`).
    _pad: [u8; 4],
    peer_id: u64,
    ipv6_words: [u32; 4],
}

#[repr(C)]
struct CMetrics {
    rx_packets: u64,
    tx_packets: u64,
}

#[repr(C)]
struct CNodeState {
    header: CHeader,
    net: CNetConfig,
    metrics: CMetrics,
}

fn foreign_c_struct() -> CNodeState {
    CNodeState {
        header: CHeader {
            magic: 0x5041_5243,
            version: 9,
            flags: 0x0003,
        },
        net: CNetConfig {
            mtu: 1500,
            _pad: [0xAA; 4], // simulates live C stack/heap garbage in alignment padding
            peer_id: 0xDEAD_BEEF_CAFE_0001,
            ipv6_words: [0x2001_0db8, 0x85a3_0000, 0x0000_8a2e, 0x0370_7334],
        },
        metrics: CMetrics {
            rx_packets: 10_000,
            tx_packets: 9_500,
        },
    }
}

/// Raw 52-byte capture of the same logical C struct from a 32-bit big-endian target
/// (4-byte `int64_t` alignment -> zero padding inside `NetConfig`).
#[rustfmt::skip]
const FOREIGN_BE32_BYTES: [u8; 52] = [
    // Header (8 B): magic=0x50415243, version=9, flags=3
    0x50, 0x41, 0x52, 0x43, 0x00, 0x09, 0x00, 0x03,
    // NetConfig (28 B): mtu=1500, peer_id=0xDEADBEEFCAFE0001, ipv6_words[4]
    0x00, 0x00, 0x05, 0xdc,
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x01,
    0x20, 0x01, 0x0d, 0xb8, 0x85, 0xa3, 0x00, 0x00,
    0x00, 0x00, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x34,
    // Metrics (16 B): rx_packets=10_000, tx_packets=9_500
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x1c,
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert!(cfg!(target_endian = "little") && size_of::<CNodeState>() == 56);

    let pool = pool();
    let desc = pool.message_by_name("example.cstruct.NodeState").unwrap();
    let c_state = foreign_c_struct();
    // SAFETY: Every byte of `CNodeState` is initialized (explicit `_pad` covers LP64 alignment).
    let c_bytes: &[u8] = unsafe {
        std::slice::from_raw_parts(
            (&c_state as *const CNodeState).cast::<u8>(),
            size_of::<CNodeState>(),
        )
    };

    // Strict mode refuses nonzero alignment padding; `.ignore_padding()` never even reads it.
    assert!(
        from_layout(
            &LayoutScheme::x86_64(),
            pool,
            desc,
            c_bytes,
            0,
            RedactionMode::None
        )
        .is_err()
    );
    let arc_lp64 = ProtoArc::from_node(Arc::new(
        from_layout(
            &LayoutScheme::x86_64().ignore_padding(),
            pool,
            desc,
            c_bytes,
            0,
            RedactionMode::None,
        )?
        .node,
    ));
    let arc_be32 = ProtoArc::from_node(Arc::new(
        from_layout(
            &LayoutScheme::be32(),
            pool,
            desc,
            FOREIGN_BE32_BYTES.as_slice(),
            0,
            RedactionMode::None,
        )?
        .node,
    ));

    // Two incompatible C ABIs (56 B LP64 LE vs 52 B 32-bit BE) converge to the exact same root.
    assert_ne!(c_bytes.len(), FOREIGN_BE32_BYTES.len());
    assert_eq!(arc_lp64.tree_hash(), arc_be32.tree_hash());

    let store = CountingBlockStore::new(MemStore::new());
    let root = arc_lp64.dehydrate(&store)?;
    let blocks_after_lp64 = store.counters().puts;
    assert_eq!(arc_be32.dehydrate(&store)?, root);
    assert_eq!(store.counters().puts - blocks_after_lp64, 0);

    // Lift into `protoarc-codegen`'s typed `NodeStateMerkle` and inspect fields directly.
    let typed = NodeStateMerkle::from_arc(arc_lp64.clone())?;
    let flat = typed.to_flat();
    assert_eq!(flat.header.magic, 0x5041_5243);
    assert_eq!(flat.net.mtu, 1500);
    assert_eq!(flat.metrics.rx_packets, 10_000);

    // Fork 256 speculative snapshots via typed `edit_sub_metrics` — Header & NetConfig stay Arc-shared.
    let base_header = match typed.as_arc()?.root().get_field(1).unwrap() {
        FieldValue::Message(NodeRef::Hot(n)) => Arc::clone(n),
        _ => unreachable!(),
    };
    let base_net = match typed.as_arc()?.root().get_field(2).unwrap() {
        FieldValue::Message(NodeRef::Hot(n)) => Arc::clone(n),
        _ => unreachable!(),
    };

    let mut latest = typed.clone();
    for i in 1..=256u64 {
        let mut forked = typed.clone();
        forked.edit_sub_metrics(MetricsEdit::SetRxPackets(10_000 + i))?;
        let forked_arc = forked.as_arc()?;
        match forked_arc.root().get_field(1).unwrap() {
            FieldValue::Message(NodeRef::Hot(h)) => assert!(Arc::ptr_eq(&base_header, h)),
            _ => unreachable!(),
        }
        match forked_arc.root().get_field(2).unwrap() {
            FieldValue::Message(NodeRef::Hot(n)) => assert!(Arc::ptr_eq(&base_net, n)),
            _ => unreachable!(),
        }
        forked_arc.dehydrate(&store)?;
        latest = forked;
    }

    let rx_path = FieldPath::fields(&[3, 1]);
    let last_arc = latest.as_arc()?;
    let proof = last_arc.prove_with(&rx_path, &Sha256Alg::new())?;
    assert!(verify_proof(
        last_arc.tree_hash(),
        &proof,
        RedactionMode::None
    ));

    println!(
        "Foreign #[repr(C)] LP64 struct: {} B | Foreign 32-bit BE capture: {} B",
        c_bytes.len(),
        FOREIGN_BE32_BYTES.len()
    );
    println!("Canonical TreeHash match: {root} (0 extra blocks for 2nd ABI)");
    println!(
        "256 typed COW forks (edit_sub_metrics): Header & NetConfig 100% Arc-shared; {} total unique blocks ({} per fork)",
        store.inner().len(),
        (store.inner().len() - blocks_after_lp64 as usize) / 256
    );
    Ok(())
}
