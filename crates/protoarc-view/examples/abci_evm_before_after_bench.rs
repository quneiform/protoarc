// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Before / After release benchmark for ProtoArc 0.7 + extended `protoarc-view` decoders
//! across 5 real ABCI, Celestia, EVM, and multi-consumer `FunctorDemand` workloads.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use protoarc_tree::{
    Bytes, DerivationId, FieldPath, FieldValue, FunctorDemand, MAP_COLLECTION_THRESHOLD, MapKey,
    MapScheme, MerkleMap, PathStep, ProtoArc, ProtoNode, RedactionMode, RegionMask, Scalar,
    Sha256Alg, verify_field_byte_range_proof, verify_proof,
};
use protoarc_view::{InTree, Pages, celestia, http, json, rlp, ssz};

fn build_eip1559_tx_bytes(nonce: u64, calldata: &[u8]) -> Vec<u8> {
    let items = vec![
        rlp::encode_u64(1),
        rlp::encode_u64(nonce),
        rlp::encode_u64(1_500_000_000),
        rlp::encode_u64(30_000_000_000),
        rlp::encode_u64(120_000),
        rlp::encode_bytes(&[0xab; 20]),
        rlp::encode_u64(1_000_000),
        rlp::encode_bytes(calldata),
        rlp::encode_list(&[]),
        rlp::encode_u64(1),
        rlp::encode_bytes(&[0x11; 32]),
        rlp::encode_bytes(&[0x22; 32]),
    ];
    let mut raw = vec![0x02u8];
    raw.extend_from_slice(&rlp::encode_list(&items));
    raw
}

fn main() {
    let sha = Sha256Alg::new();
    println!("=== ProtoArc 0.7 + protoarc-view Before / After Benchmark ===\n");

    // ── 1. FunctorDemand::affected_derivations scaling (16 .. 4096 consumers) ──
    println!(
        "1. FunctorDemand::affected_derivations (1 dirty page write vs N registered consumers):"
    );
    for &consumers in &[16u64, 256, 1024, 4096] {
        let mut demand = FunctorDemand::new();
        demand.register(
            &RegionMask::from_path(&FieldPath::new(vec![
                PathStep::wildcard(1).with_byte_range(protoarc_tree::ByteRange::bounded(0, 32)),
            ])),
            DerivationId::from_name("global_hdr"),
        );
        for i in 0..consumers {
            demand.register(
                &RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::key(1, i).with_byte_range(protoarc_tree::ByteRange::bounded(32, 128)),
                ])),
                DerivationId::from_name(&format!("c_{i}")),
            );
        }
        let write = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, consumers / 2)
                .with_byte_range(protoarc_tree::ByteRange::bounded(64, 96)),
        ]));

        let iters = if consumers >= 1024 { 5 } else { 50 };
        let t_before = Instant::now();
        let mut before_cnt = 0;
        for _ in 0..iters {
            before_cnt = demand.affected_derivations_linear_scan(&write).len();
        }
        let before_us = t_before.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let t_after = Instant::now();
        let mut after_cnt = 0;
        for _ in 0..500 {
            after_cnt = demand.affected_derivations(&write).len();
        }
        let after_us = t_after.elapsed().as_secs_f64() * 1e6 / 500.0;
        assert_eq!(before_cnt, after_cnt);
        println!(
            "   N={consumers:4}: BEFORE linear_scan {before_us:9.1} us  ->  AFTER restrict() {after_us:6.2} us  ({:.1}x faster, {after_cnt} affected)",
            before_us / after_us.max(0.01)
        );
    }

    // Also measure list-index targeted write and broadcast all-map-keys write across 16 and 512 consumers:
    for consumers in [16usize, 512] {
        let mut list_demand = FunctorDemand::new();
        let mut map_demand = FunctorDemand::new();
        for i in 0..consumers {
            let id = DerivationId::from_name(&format!("c_{i}"));
            list_demand.register(
                &RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::index(2, i)
                        .with_byte_range(protoarc_tree::ByteRange::bounded(0, 128)),
                ])),
                id,
            );
            map_demand.register(
                &RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::key(1, i as u64)
                        .with_byte_range(protoarc_tree::ByteRange::bounded(0, 128)),
                ])),
                id,
            );
        }
        let w_list = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::index(2, consumers / 2)
                .with_byte_range(protoarc_tree::ByteRange::bounded(32, 64)),
        ]));
        let w_all = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::wildcard(1).with_byte_range(protoarc_tree::ByteRange::bounded(32, 64)),
        ]));
        let t_l = Instant::now();
        for _ in 0..500 {
            assert_eq!(list_demand.affected_derivations(&w_list).len(), 1);
        }
        let list_us = t_l.elapsed().as_secs_f64() * 1e6 / 500.0;

        let t_a = Instant::now();
        for _ in 0..50 {
            assert_eq!(map_demand.affected_derivations(&w_all).len(), consumers);
        }
        let all_ms = t_a.elapsed().as_secs_f64() * 1e3 / 50.0;
        println!(
            "   N={consumers:4} shapes: one_list_index={list_us:6.2} us | all_map_keys={all_ms:6.3} ms"
        );
    }

    // ── 2. EVM 24 KiB contract bytecode + SSZ BeaconBlockHeader ──
    println!(
        "\n2. EVM 24 KiB Contract Bytecode (1 jumped-to 4 KiB chunk) & SSZ BeaconBlockHeader:"
    );
    let code_24k = vec![0x60u8; 24 * 1024];
    let mut hdr_112 = vec![0u8; 112];
    hdr_112[48..80].fill(0x44);
    let evm_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1u32, FieldValue::Bytes(Bytes::from(code_24k.clone()))),
            (2u32, FieldValue::Bytes(Bytes::from(hdr_112))),
        ]),
        Vec::new(),
    )));
    let evm_root = evm_arc.tree_hash();
    let code_path = FieldPath::fields(&[1]);
    let hdr_path = FieldPath::fields(&[2]);

    // BEFORE: full FieldProof reveals all 24,576 bytes; AFTER: FieldByteRangeProof reveals only 4,096 bytes!
    let t_b = Instant::now();
    let fp_full = evm_arc.prove_with(&code_path, &sha).unwrap();
    let b_prove_us = t_b.elapsed().as_micros();
    let t_bv = Instant::now();
    assert!(verify_proof(evm_root, &fp_full, RedactionMode::None));
    let b_ver_us = t_bv.elapsed().as_micros();

    let t_a = Instant::now();
    let fbr = evm_arc
        .prove_byte_range_with(
            &code_path,
            protoarc_tree::ByteRange::bounded(12_288, 12_352),
            &sha,
        )
        .unwrap();
    let a_prove_us = t_a.elapsed().as_micros();
    let t_av = Instant::now();
    assert!(verify_field_byte_range_proof(
        evm_root,
        &fbr,
        RedactionMode::None
    ));
    let a_ver_us = t_av.elapsed().as_micros();
    let opened_bytes: usize = fbr.range_proof.chunks.iter().map(Vec::len).sum();
    println!(
        "   24 KiB bytecode: BEFORE whole FieldProof {} B (prove {b_prove_us} us / verify {b_ver_us} us)  ->  \
         AFTER FieldByteRangeProof {opened_bytes} B ({:.1}x less payload, prove {a_prove_us} us / verify {a_ver_us} us)",
        code_24k.len(),
        code_24k.len() as f64 / opened_bytes as f64
    );

    let ssz_spec = ssz::beacon_block_header_spec();
    let hdr_src = InTree::new(&evm_arc, &hdr_path).unwrap().unwrap();
    let t_ssz_full = Instant::now();
    for _ in 0..10_000 {
        let _ = ssz::decode(&hdr_src, &ssz_spec).outcome.unwrap();
    }
    let full_hdr_ns = t_ssz_full.elapsed().as_nanos() as f64 / 10_000.0;
    let t_ssz_fixed = Instant::now();
    let mut sr_bits = 0;
    for _ in 0..10_000 {
        let r = ssz::read_fixed_field(&hdr_src, &ssz_spec, ssz::beacon_header::STATE_ROOT);
        sr_bits = r.read.bits();
        let _ = r.outcome.unwrap();
    }
    let fixed_hdr_ns = t_ssz_fixed.elapsed().as_nanos() as f64 / 10_000.0;
    println!(
        "   SSZ BeaconBlockHeader state_root: BEFORE full decode {full_hdr_ns:.0} ns (112 B read)  ->  \
         AFTER read_fixed_field {fixed_hdr_ns:.0} ns ({} B read, {:.1}x faster)",
        sr_bits / 8,
        full_hdr_ns / fixed_hdr_ns.max(1.0)
    );

    // ── 3. EVM RLP EIP-1559 Tx inside 512-tx Radix16V1 block ──
    println!("\n3. EVM RLP EIP-1559 Block (512 txs x ~4.2 KiB calldata in Radix16V1 map):");
    let calldata = vec![0xcd; 4096];
    let raw_txs: Vec<Vec<u8>> = (0..512u64)
        .map(|i| build_eip1559_tx_bytes(i, &calldata))
        .collect();

    // BEFORE: unpack every RLP tx into a 13-field ProtoNode + hash entire unpacked block!
    let t_unpack = Instant::now();
    let unpacked_entries: Vec<(MapKey, FieldValue)> = raw_txs
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let tmp_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::copy_from_slice(raw)))]),
                Vec::new(),
            )));
            let src = InTree::new(&tmp_arc, &FieldPath::fields(&[1]))
                .unwrap()
                .unwrap();
            let view = rlp::eip1559_tx(&src).outcome.unwrap();
            (
                MapKey::Uint(i as u64),
                FieldValue::Message(protoarc_tree::NodeRef::Hot(Arc::new(view.node))),
            )
        })
        .collect();
    let unpacked_arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(
            1u32,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(unpacked_entries).unwrap())),
        )]),
        Vec::new(),
    )));
    let _ = unpacked_arc.tree_hash();
    let unpack_ms = t_unpack.elapsed().as_secs_f64() * 1e3;

    // AFTER: store verbatim signed RLP bytes (zero unpack, zero signature re-encoding) + on-demand view & prove_in!
    let t_verb = Instant::now();
    let verbatim_entries: Vec<(MapKey, FieldValue)> = raw_txs
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            (
                MapKey::Uint(i as u64),
                FieldValue::Bytes(Bytes::copy_from_slice(raw)),
            )
        })
        .collect();
    let verbatim_arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(
            1u32,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(verbatim_entries).unwrap())),
        )]),
        Vec::new(),
    )));
    let verb_root = verbatim_arc.tree_hash();
    let verb_ms = t_verb.elapsed().as_secs_f64() * 1e3;

    // Prove ONLY `to` (20 B) of tx #256 from verbatim block:
    let tx256_path = FieldPath::new(vec![PathStep::key(1, 256u64)]);
    let tx256_src = InTree::new(&verbatim_arc, &tx256_path).unwrap().unwrap();
    let t_view_prove = Instant::now();
    let tx_view = rlp::eip1559_tx(&tx256_src).outcome.unwrap();
    let to_proofs = tx_view.parts[&FieldPath::fields(&[rlp::tx_field::TO])]
        .carrier
        .prove_in(&verbatim_arc, &sha)
        .unwrap();
    let view_prove_us = t_view_prove.elapsed().as_micros();
    assert!(verify_field_byte_range_proof(
        verb_root,
        &to_proofs[0],
        RedactionMode::None
    ));
    println!(
        "   512-tx block ingest+root: BEFORE full RLP->ProtoNode unpack {unpack_ms:.2} ms  ->  \
         AFTER verbatim RLP bytes {verb_ms:.2} ms ({:.2}x faster) | on-demand view+prove(`to`) {view_prove_us} us ({} chunk opened)",
        unpack_ms / verb_ms.max(0.01),
        to_proofs[0].range_proof.chunks.len()
    );

    // ── 4. EVM JSON-RPC over HTTP in Pages (page-isolated redaction of Authorization header) ──
    println!(
        "\n4. EVM JSON-RPC over HTTP in Radix16V1 Pages (page-isolated redaction of `Authorization`):"
    );
    let secret = b"Bearer top-secret-jwt-token";
    let pad = "p".repeat(4000);
    let rpc_body =
        br#"{"jsonrpc":"2.0","method":"eth_call","params":[{"to":"0xdeadbeef"},"latest"],"id":1}"#;
    let rpc_req = format!(
        "POST /rpc HTTP/1.1\r\nHost: evm.local\r\nAuthorization: {}\r\nX-Pad: {}\r\nContent-Length: {}\r\n\r\n{}",
        std::str::from_utf8(secret).unwrap(),
        pad,
        rpc_body.len(),
        std::str::from_utf8(rpc_body).unwrap()
    );
    let rpc_bytes = rpc_req.as_bytes();
    let rpc_entries: Vec<(MapKey, FieldValue)> = (0..64u64)
        .map(|pid| {
            let mut page = vec![0u8; 4096];
            let lo = pid as usize * 4096;
            if lo < rpc_bytes.len() {
                let hi = (lo + 4096).min(rpc_bytes.len());
                page[..hi - lo].copy_from_slice(&rpc_bytes[lo..hi]);
            }
            (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
        })
        .collect();
    let rpc_arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(
            1u32,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(rpc_entries).unwrap())),
        )]),
        Vec::new(),
    )));
    let rpc_root = rpc_arc.tree_hash();
    let pages = Pages::new(&rpc_arc, 1, 4096, rpc_bytes.len() as u64);
    let t_rpc = Instant::now();
    let http_view = http::request(&pages).outcome.unwrap();
    let body_src = http::body(&pages).unwrap();
    let json_view = json::parse(&body_src).outcome.unwrap();
    let method_part = &json_view.parts[&json::object_string_path(&["method"])];
    let auth_carrier = &http_view.parts[&http::header(1, http::VALUE)].carrier;
    assert!(auth_carrier.is_disjoint(&method_part.carrier));
    let method_proofs = method_part.carrier.prove_in(&rpc_arc, &sha).unwrap();
    assert!(verify_field_byte_range_proof(
        rpc_root,
        &method_proofs[0],
        RedactionMode::None
    ));
    let secret_in_proof = method_proofs[0]
        .range_proof
        .chunks
        .iter()
        .any(|c| c.windows(secret.len()).any(|w| w == secret));
    assert!(!secret_in_proof, "secret leaked into proof!");
    let opened_bytes = method_proofs[0].range_proof.opened.end.unwrap()
        - method_proofs[0].range_proof.opened.start;
    let rpc_us = t_rpc.elapsed().as_micros();
    println!(
        "   Nested Pages -> HTTP -> Derived body -> JSON -> prove_in(`method`): {rpc_us} us (carrier={} B, opened={} B, secret_in_proof={secret_in_proof}, extracted={})",
        method_part.carrier.bits() / 8,
        opened_bytes,
        std::str::from_utf8(&method_proofs[0].range_proof.extract_bytes().unwrap()).unwrap()
    );

    // ── 5. ABCI / Celestia 1,024 x 512 B DA Shares (512 KiB block) + TxRaw ──
    println!("\n5. ABCI / Celestia 1,024 x 512 B DA Shares (512 KiB block):");
    let share_count = 1024u64;
    let total_bytes = (share_count * celestia::SHARE_SIZE) as usize;
    let mut da_block = vec![0u8; total_bytes];
    for s in 0..share_count {
        let base = (s * celestia::SHARE_SIZE) as usize;
        da_block[base] = 0;
        da_block[base + 1..base + 29].fill((s & 0xff) as u8);
        da_block[base + 29] = 0x01;
        da_block[base + 30..base + 34].copy_from_slice(&400u32.to_be_bytes());
    }

    // BEFORE: unpack all 1,024 shares into ProtoNode messages + prove whole 512 KiB blob (128 chunks).
    let t_da_before = Instant::now();
    let unpacked_shares: Vec<FieldValue> = (0..share_count)
        .map(|s| {
            let base = (s * celestia::SHARE_SIZE) as usize;
            let mut f = BTreeMap::new();
            f.insert(
                1,
                FieldValue::Scalar(Scalar::Uint32(u32::from(da_block[base]))),
            );
            f.insert(
                2,
                FieldValue::Bytes(Bytes::copy_from_slice(&da_block[base + 1..base + 29])),
            );
            f.insert(
                8,
                FieldValue::Bytes(Bytes::copy_from_slice(&da_block[base + 34..base + 512])),
            );
            FieldValue::Message(protoarc_tree::NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::None,
                f,
                Vec::new(),
            ))))
        })
        .collect();
    let unpacked_da_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Repeated(Arc::from(unpacked_shares)))]),
        Vec::new(),
    )));
    let _ = unpacked_da_arc.tree_hash();
    let da_before_ms = t_da_before.elapsed().as_secs_f64() * 1e3;

    // AFTER: keep raw 512 KiB block across 128 x 4 KiB pages in Radix16V1 map, scan all 1,024 namespaces
    // via celestia::read_share_namespace (29 B / share = 5.7% bytes read), prove 1 share namespace!
    let t_da_after = Instant::now();
    let da_pages: Vec<(MapKey, FieldValue)> = (0..(total_bytes / 4096) as u64)
        .map(|pid| {
            let lo = pid as usize * 4096;
            (
                MapKey::Uint(pid),
                FieldValue::Bytes(Bytes::copy_from_slice(&da_block[lo..lo + 4096])),
            )
        })
        .collect();
    let da_arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(
            1u32,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(da_pages).unwrap())),
        )]),
        Vec::new(),
    )));
    let da_root = da_arc.tree_hash();
    let da_after_ms = t_da_after.elapsed().as_secs_f64() * 1e3;

    let da_view_pages = Pages::new(&da_arc, 1, 4096, total_bytes as u64);
    let t_scan = Instant::now();
    let mut matched = 0usize;
    for s in 0..share_count {
        let (ns, _) = celestia::read_share_namespace(&da_view_pages, s)
            .outcome
            .unwrap();
        if ns[1] == 42 {
            matched += 1;
        }
    }
    let scan_us = t_scan.elapsed().as_micros();

    let (_, ns_part) = celestia::read_share_namespace(&da_view_pages, 42)
        .outcome
        .unwrap();
    let t_ns_p = Instant::now();
    let ns_proofs = ns_part.carrier.prove_in(&da_arc, &sha).unwrap();
    let ns_prove_us = t_ns_p.elapsed().as_micros();
    let t_ns_v = Instant::now();
    assert!(verify_field_byte_range_proof(
        da_root,
        &ns_proofs[0],
        RedactionMode::None
    ));
    let ns_ver_us = t_ns_v.elapsed().as_micros();
    let ns_opened: usize = ns_proofs[0].range_proof.chunks.iter().map(Vec::len).sum();
    println!(
        "   512 KiB DA block ingest+root: BEFORE unpack 1,024 ProtoNodes {da_before_ms:.2} ms  ->  \
         AFTER raw 4 KiB Pages {da_after_ms:.2} ms ({:.2}x faster)",
        da_before_ms / da_after_ms.max(0.01)
    );
    println!(
        "   1,024-share namespace scan (29/512 B = 5.7% bytes read): {scan_us} us ({matched} matches) | \
         Single-share namespace proof: {ns_opened} B opened vs {total_bytes} B full block ({:.0}x smaller, prove {ns_prove_us} us / verify {ns_ver_us} us)",
        total_bytes as f64 / ns_opened as f64
    );
}
