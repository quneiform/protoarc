// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wireshark-style decomposition of a raw captured HTTP/TCP/IPv4/Ethernet wire frame.
//!
//! Reads an actual 324-byte raw wire packet capture (`fixtures/http_charge_frame.bin`, with real
//! RFC 1071 IPv4 and RFC 793 TCP checksums — NOT constructed by `to_layout`), loads it into a
//! 64 B chunked `ProtoArc`, dissects all five layers directly from `proto/wireshark_http.proto`'s
//! Wireshark-style `protocol` and `display` annotations, lifts binary layers into
//! `protoarc-codegen`'s typed structs, forks 64 forwarded hops patched by Wireshark display filter
//! (`ip.ttl` and `tcp.seq`) while sharing untouched HTTP/JSON chunks, and verifies no-std
//! selective-disclosure proofs with 0 B leakage of the `Authorization` bearer header.
//!
//! Run:
//!   cargo run -p protoarc-arcstar-examples --example wireshark_http_packet

use std::sync::Arc;

use protoarc::layout::{LayoutScheme, dissect_layers};
use protoarc::view::InTree;
use protoarc::{
    CountingBlockStore, ExposureTracker, FieldPath, FieldValue, MemStore, ProtoArc, RedactionMode,
    Scalar, Sha256Alg, rule,
};
use protoarc_arcstar_examples::pool;
use protoarc_arcstar_examples::protoarc_compiled_merkle::{Ipv4HeaderMerkle, TcpHeaderMerkle};

/// Authentic raw 324-byte Ethernet II + IPv4 + TCP + HTTP/1.1 + JSON wire packet capture.
const RAW_CAPTURED_FRAME: &[u8] = include_bytes!("../fixtures/http_charge_frame.bin");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = pool();
    let eth_desc = pool.message_by_name("example.net.EthernetHeader").unwrap();
    let net = LayoutScheme::network_be();

    // 1. Load the raw captured wire packet directly into a 64 B chunked ProtoArc and dissect.
    const CHUNK_SIZE: usize = 64;
    let packet_arc = InTree::build_chunked(1, CHUNK_SIZE, RAW_CAPTURED_FRAME)?;
    let wire = InTree::new(&packet_arc, &FieldPath::fields(&[1]))?.unwrap();
    let packet = dissect_layers(&net, pool, eth_desc, &wire, 0)?;

    println!("{}", packet.format_tree());

    // Lift dissected IPv4 and TCP layers directly into `protoarc-codegen` typed structs.
    let ip_typed = Ipv4HeaderMerkle::from_arc(ProtoArc::from_node(Arc::new(
        packet.layer("ip").unwrap().node.clone(),
    )))?
    .to_flat();
    let tcp_typed = TcpHeaderMerkle::from_arc(ProtoArc::from_node(Arc::new(
        packet.layer("tcp").unwrap().node.clone(),
    )))?
    .to_flat();
    assert_eq!(
        (ip_typed.word0.version, ip_typed.ttl, ip_typed.protocol),
        (4, 64, 6)
    );
    assert_eq!((tcp_typed.src_port, tcp_typed.dst_port), (52418, 80));

    // 2. Structural sharing across 64 forwarded hops / retransmissions patched by Wireshark filter.
    let store = CountingBlockStore::new(MemStore::new());
    let base_root = packet_arc.dehydrate(&store)?;
    let base_blocks = store.counters().puts;

    for hop in 1..=64u32 {
        let mut hop_arc = packet_arc.fork_patch(&packet.patch_field_by_filter(
            &net,
            pool,
            &wire,
            "ip.ttl",
            &FieldValue::Scalar(Scalar::Uint32(64 - (hop % 32))),
        )?)?;
        let hop_wire = InTree::new(&hop_arc, &FieldPath::fields(&[1]))?.unwrap();
        let hop_dissect = dissect_layers(&net, pool, eth_desc, &hop_wire, 0)?;
        hop_arc = hop_arc.fork_patch(&hop_dissect.patch_field_by_filter(
            &net,
            pool,
            &hop_wire,
            "tcp.seq",
            &FieldValue::Scalar(Scalar::Uint32(1_000_001 + hop * 1460)),
        )?)?;
        hop_arc.dehydrate(&store)?;
    }
    let blocks_per_hop = (store.counters().puts - base_blocks) / 64;

    // 3. Selective disclosure directly against the raw captured wire packet Merkle root:
    //    prove `tcp.dstport`, `http.request.method`, and `json.amount` in no-std while keeping
    //    `http.header.authorization` completely hidden (0 B collateral leakage).
    let sha = Sha256Alg::new();
    let root = packet_arc.root_hash(&sha)?;
    let auth_mask = packet
        .field("http.header.authorization")
        .unwrap()
        .carrier
        .to_region_mask();

    for filter in ["tcp.dstport", "http.request.method", "json.amount"] {
        let f = packet.field(filter).unwrap();
        let proofs = f.carrier.prove_in(&packet_arc, &sha)?;
        assert_eq!(proofs.len(), 1);
        assert!(rule::verify_field_byte_range_proof(
            root,
            &proofs[0],
            packet_arc.root().chunk_config(),
            RedactionMode::None,
        ));
        let audit = ExposureTracker::new().audit_byte_range_proofs(
            "auditor",
            &f.carrier.to_region_mask(),
            &f.read.to_region_mask(),
            &proofs,
            &auth_mask,
            None,
        );
        assert_eq!(audit.collateral_sensitive_bytes, 0);
        println!(
            "Proved {:<20} = {:<6} | carrier = {:>2} B | opened = {:>2} B / {} B | auth secret collateral = 0 B",
            filter,
            f.formatted,
            audit.carrier_bytes,
            audit.opened_bytes,
            RAW_CAPTURED_FRAME.len()
        );
    }

    println!(
        "\nRaw capture root {base_root} ({} B wire frame, {CHUNK_SIZE} B chunks): {base_blocks} initial blocks; 64 patched hops added ~{blocks_per_hop} blocks/hop (untouched HTTP/JSON chunks shared)",
        RAW_CAPTURED_FRAME.len()
    );
    Ok(())
}
