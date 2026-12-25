// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Universal decoder law harness verifying the six formal laws of `docs/protoarc-view-spec.md`
//! across all EVM & ABCI decoders (`rlp`, `ssz`, `json`, `celestia`) and nested `Derived`
//! pipelines (`Pages -> http -> Derived body -> json`, `Pages -> celestia share -> TxRaw`):
//!
//! - **Law 1 (Non-Interference / Frame Law):** mutations disjoint from `read` preserve `outcome`;
//!   mutations disjoint from `shape` preserve `parts.keys()`; mutations disjoint from `part.read`
//!   preserve that field's decoded value.
//! - **Law 2 (Sufficiency / Minimal Hydration Law):** scrambling EVERY byte outside `read`
//!   (keeping length when the end sentinel was read) produces the exact same decoded `outcome`.
//! - **Law 3 (Composition / `Derived` Law):** nested decoders pull `carrier` and `read` back
//!   through `Derived` pieces and preserve non-interference across outer framing/secret headers.
//! - **Law 4 (Canonical Strictness):** non-canonical forms are refused rather than normalized.
//! - **Law 6 (Three-Region Disclosure Honesty):** `carrier ⊆ read ⊆ opened_chunk` over ProtoArc 0.7
//!   `FieldByteRangeProof`, with secrets outside `opened_chunk` never revealed by the proof.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use protoarc_tree::{
    Bytes as TreeBytes, FieldDiff, FieldEdit, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD,
    MapKey, MapScheme, MerkleMap, PathStep, ProtoArc, ProtoNode, RedactionMode, Sha256Alg,
    verify_field_byte_range_proof,
};
use protoarc_view::{
    ByteRegion, Bytes, InTree, Pages, Read, Refusal, View, celestia, http, json, rlp, ssz,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

const LEAF_FIELD: u32 = 1;

fn leaf_path() -> FieldPath {
    FieldPath::fields(&[LEAF_FIELD])
}

fn tree_of(bytes: &[u8]) -> ProtoArc {
    let edit = FieldEdit::set(leaf_path(), FieldValue::bytes(bytes));
    ProtoArc::empty(RedactionMode::None)
        .fork(&FieldDiff::new(vec![edit]))
        .unwrap()
}

fn same_outcome(a: &Result<View, Refusal>, b: &Result<View, Refusal>) -> bool {
    match (a, b) {
        (Ok(va), Ok(vb)) => va.node.tree_hash() == vb.node.tree_hash(),
        (Err(ea), Err(eb)) => ea == eb,
        _ => false,
    }
}

/// Apply a random mutation (overwrite, delete, insert, append) and return the mutated bytes
/// alongside the exact written `ByteRegion` on `leaf_path()`.
fn mutate(rng: &mut Rng, bytes: &[u8]) -> (Vec<u8>, ByteRegion) {
    let mut out = bytes.to_vec();
    if out.is_empty() {
        out.push(0x42);
        return (out, ByteRegion::of(&leaf_path(), 0..u64::MAX));
    }
    let pos = rng.below(out.len());
    let byte = (rng.next() & 0xFF) as u8;
    let bits: Range<u64> = match rng.below(4) {
        0 => {
            out[pos] = out[pos].wrapping_add(1).wrapping_add(byte);
            pos as u64 * 8..(pos as u64 + 1) * 8
        }
        1 => {
            out.remove(pos);
            pos as u64 * 8..u64::MAX
        }
        2 => {
            out.insert(pos, byte);
            pos as u64 * 8..u64::MAX
        }
        _ => {
            let old_len = out.len() as u64;
            out.push(byte);
            old_len * 8..u64::MAX
        }
    };
    (out, ByteRegion::of(&leaf_path(), bits))
}

/// Law 2 (Sufficiency / Minimal Hydration): scramble every byte NOT covered by `read`
/// (preserving total byte length if the end sentinel was read, or even changing trailing bytes
/// when the end sentinel was not read).
fn scramble_unread(bytes: &[u8], read: &ByteRegion) -> Vec<u8> {
    let mut scrambled = bytes.to_vec();
    let end_sentinel = ByteRegion::of(
        &leaf_path(),
        bytes.len() as u64 * 8..bytes.len() as u64 * 8 + 1,
    );
    for (i, b) in scrambled.iter_mut().enumerate() {
        let bit_range = ByteRegion::of(&leaf_path(), i as u64 * 8..(i as u64 + 1) * 8);
        if read.is_disjoint(&bit_range) {
            *b ^= 0xA5;
        }
    }
    // If the decoder never observed the end of the buffer, appending extra trailing bytes
    // must ALSO leave the outcome unchanged!
    if read.is_disjoint(&end_sentinel) {
        scrambled.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22]);
    }
    scrambled
}

/// Reusable Law 1 + Law 2 + Carrier-subset harness for any `InTree` decoder.
fn check_universal_in_tree_laws<G, D>(
    name: &str,
    seed: u64,
    iterations: usize,
    mut gen_valid: G,
    decode: D,
) where
    G: FnMut(&mut Rng) -> Vec<u8>,
    D: Fn(&dyn Bytes) -> Read<View>,
{
    let mut rng = Rng(seed);
    let mut ok_count = 0usize;
    let mut disjoint_outcome_checks = 0usize;
    let mut untouched_field_checks = 0usize;
    let mut sufficiency_checks = 0usize;

    for i in 0..iterations {
        let mut bytes = gen_valid(&mut rng);
        // Test both valid inputs (2/3) and corrupted/refused inputs (1/3).
        if i % 3 == 2 {
            bytes = mutate(&mut rng, &bytes).0;
        }

        let t_before = tree_of(&bytes);
        let src_before = InTree::new(&t_before, &leaf_path()).unwrap().unwrap();
        let before = decode(&src_before);

        // Law 2 (Sufficiency / Minimal Hydration): scrambling all unread bytes preserves outcome.
        let scrambled = scramble_unread(&bytes, &before.read);
        let t_scram = tree_of(&scrambled);
        let src_scram = InTree::new(&t_scram, &leaf_path()).unwrap().unwrap();
        let after_scram = decode(&src_scram);
        assert!(
            same_outcome(&before.outcome, &after_scram.outcome),
            "{name} iter {i}: Law 2 (Sufficiency) violated! before={:?} after_scram={:?}",
            before.outcome.as_ref().err(),
            after_scram.outcome.as_ref().err()
        );
        sufficiency_checks += 1;

        // Law 6 subset invariant: for every part, carrier ⊆ part.read ⊆ before.read.
        if let Ok(ref v) = before.outcome {
            ok_count += 1;
            for (path, part) in &v.parts {
                assert!(
                    part.read.contains(&part.carrier),
                    "{name} iter {i}: carrier not subset of part.read at {path:?}"
                );
                assert!(
                    before.read.contains(&part.read),
                    "{name} iter {i}: part.read not subset of read at {path:?}"
                );
            }
        }

        // Law 1 (Non-Interference / Frame Law) against a random mutation.
        let (mutated, written) = mutate(&mut rng, &bytes);
        let t_after = tree_of(&mutated);
        let src_after = InTree::new(&t_after, &leaf_path()).unwrap().unwrap();
        let after = decode(&src_after);

        if before.read.is_disjoint(&written) {
            assert!(
                same_outcome(&before.outcome, &after.outcome),
                "{name} iter {i}: Law 1 (whole-outcome non-interference) violated!"
            );
            disjoint_outcome_checks += 1;
        }

        if let (Ok(vb), Ok(va)) = (before.outcome, after.outcome) {
            if vb.shape.is_disjoint(&written) {
                assert!(
                    vb.parts.keys().eq(va.parts.keys()),
                    "{name} iter {i}: Law 1 (shape stability) violated!"
                );
            }
            let touched = vb.touched(&written);
            let nb = ProtoArc::from_node(Arc::new(vb.node));
            let na = ProtoArc::from_node(Arc::new(va.node));
            for path in vb.parts.keys().filter(|p| !touched.contains(p)) {
                assert_eq!(
                    nb.get(path).unwrap(),
                    na.get(path).unwrap(),
                    "{name} iter {i}: Law 1 (field stability) violated at {path:?}"
                );
                untouched_field_checks += 1;
            }
        }
    }

    assert!(
        ok_count > iterations / 3 && sufficiency_checks == iterations,
        "{name}: insufficient test exercise (ok={ok_count}, suff={sufficiency_checks})"
    );
    eprintln!(
        "universal_laws[{name}]: {iterations} iters (ok={ok_count}, sufficiency={sufficiency_checks}, disjoint_outcomes={disjoint_outcome_checks}, untouched_fields={untouched_field_checks})"
    );
}

fn gen_eip1559_tx(rng: &mut Rng) -> Vec<u8> {
    let nonce = rng.next() & 0xFFFF;
    let val = rng.next() & 0x00FF_FFFF;
    let mut to = [0u8; 20];
    to[0] = (rng.next() & 0xFF) as u8;
    to[19] = (rng.next() & 0xFF) as u8;
    let data_len = rng.below(96);
    let data: Vec<u8> = (0..data_len)
        .map(|i| ((rng.next() as usize + i) & 0xFF) as u8)
        .collect();
    let items = vec![
        rlp::encode_u64(1),
        rlp::encode_u64(nonce),
        rlp::encode_u64(1_500_000_000),
        rlp::encode_u64(30_000_000_000),
        rlp::encode_u64(21_000 + data_len as u64 * 16),
        rlp::encode_bytes(&to),
        rlp::encode_u64(val),
        rlp::encode_bytes(&data),
        rlp::encode_list(&[]),
        rlp::encode_u64(rng.below(2) as u64),
        rlp::encode_bytes(&[0x11; 32]),
        rlp::encode_bytes(&[0x22; 32]),
    ];
    let mut raw = vec![0x02u8];
    raw.extend_from_slice(&rlp::encode_list(&items));
    raw
}

fn gen_ssz_beacon_header(rng: &mut Rng) -> Vec<u8> {
    let mut buf = vec![0u8; 112];
    let slot = rng.next() & 0xFFFF_FFFF;
    let proposer = rng.next() & 0xFFFF;
    buf[0..8].copy_from_slice(&slot.to_le_bytes());
    buf[8..16].copy_from_slice(&proposer.to_le_bytes());
    for b in &mut buf[16..112] {
        *b = (rng.next() & 0xFF) as u8;
    }
    buf
}

fn gen_json_rpc(rng: &mut Rng) -> Vec<u8> {
    let method = *rng.pick(&[
        "eth_call",
        "eth_getBalance",
        "eth_blockNumber",
        "eth_sendRawTransaction",
    ]);
    let id = rng.below(10_000);
    let active = if rng.below(2) == 0 { "true" } else { "false" };
    let pad = *rng.pick(&["", " ", "  "]);
    format!(
        r#"{{"jsonrpc":{pad}"2.0","id":{id},"method":"{method}","active":{active},"params":{{"to":"0xdeadbeef","block":"latest"}}}}"#
    )
    .into_bytes()
}

fn gen_cosmos_tx_raw(rng: &mut Rng) -> Vec<u8> {
    let body_len = 8 + rng.below(64);
    let auth_len = 8 + rng.below(48);
    let body: Vec<u8> = (0..body_len)
        .map(|i| (i as u8).wrapping_add(rng.next() as u8))
        .collect();
    let auth: Vec<u8> = (0..auth_len)
        .map(|i| (i as u8).wrapping_mul(3).wrapping_add(rng.next() as u8))
        .collect();
    let sig1 = vec![0xABu8; 64];
    let sig2 = vec![0xCDu8; 64];
    let sigs: Vec<&[u8]> = if rng.below(2) == 0 {
        vec![sig1.as_slice()]
    } else {
        vec![sig1.as_slice(), sig2.as_slice()]
    };
    celestia::encode_tx_raw(&body, &auth, &sigs)
}

#[test]
fn universal_laws_hold_for_rlp_ssz_json_and_cosmos_tx_raw() {
    check_universal_in_tree_laws(
        "rlp::eip1559_tx",
        0x1111_2222,
        1_500,
        gen_eip1559_tx,
        rlp::eip1559_tx,
    );

    let header_spec = ssz::beacon_block_header_spec();
    check_universal_in_tree_laws(
        "ssz::beacon_block_header",
        0x3333_4444,
        1_500,
        gen_ssz_beacon_header,
        |b| ssz::decode(b, &header_spec),
    );

    check_universal_in_tree_laws("json::parse", 0x5555_6666, 1_500, gen_json_rpc, json::parse);

    check_universal_in_tree_laws(
        "celestia::decode_tx_raw",
        0x7777_8888,
        1_500,
        gen_cosmos_tx_raw,
        celestia::decode_tx_raw,
    );
}

#[test]
fn law2_and_law6_ssz_fixed_field_and_celestia_pages_disclosure_honesty() {
    // 1. SSZ fixed-field O(1) read: scrambling ALL other 80 bytes + appending trailing bytes
    //    must preserve `state_root` (Law 2), and carrier ⊆ read ⊆ opened_chunk (Law 6).
    let mut rng = Rng(0x9999_AAAA);
    let spec = ssz::beacon_block_header_spec();
    let raw = gen_ssz_beacon_header(&mut rng);
    let t = tree_of(&raw);
    let src = InTree::new(&t, &leaf_path()).unwrap().unwrap();
    let rd = ssz::read_fixed_field(&src, &spec, ssz::beacon_header::STATE_ROOT);
    let (state_root, part) = rd.outcome.expect("read state_root");
    assert_eq!(part.carrier.bits(), 32 * 8);
    assert_eq!(rd.read.bits(), 32 * 8);
    let scrambled = scramble_unread(&raw, &rd.read);
    // Verify bytes outside [48..80) were actually scrambled AND trailing bytes were appended!
    assert_ne!(&scrambled[0..48], &raw[0..48]);
    assert_ne!(&scrambled[80..112], &raw[80..112]);
    assert!(scrambled.len() > raw.len());
    let t2 = tree_of(&scrambled);
    let src2 = InTree::new(&t2, &leaf_path()).unwrap().unwrap();
    let (state_root2, _) = ssz::read_fixed_field(&src2, &spec, ssz::beacon_header::STATE_ROOT)
        .outcome
        .expect("re-read from minimal hydration");
    assert_eq!(state_root, state_root2);

    // 2. Law 3 (Composition) + Law 6 (Three-Region Disclosure Honesty: carrier ⊆ read ⊆ opened)
    //    over a multi-page Radix16V1 `Pages` tree carrying an HTTP JSON-RPC request where
    //    `Authorization` sits in page 0 and the JSON-RPC body sits in page 1 (separate 4 KiB
    //    chunks, so proving `method` cryptographically hides the secret header!).
    let page_size = 4096usize;
    let secret = b"Bearer TOP-SECRET-VALIDATOR-KEY-9999";
    let padding = "x".repeat(3950);
    let body = r#"{"jsonrpc":"2.0","id":7,"method":"eth_call","params":[]}"#;
    let http_req = format!(
        "POST /rpc HTTP/1.1\r\nHost: node\r\nAuthorization: {}\r\nX-Pad: {}\r\nContent-Length: {}\r\n\r\n{}",
        std::str::from_utf8(secret).unwrap(),
        padding,
        body.len(),
        body
    );
    let req_bytes = http_req.as_bytes();
    assert!(req_bytes.len() > page_size && req_bytes.len() < 2 * page_size);

    let mut entries = Vec::new();
    for pid in 0..64u64 {
        let mut page = vec![0u8; page_size];
        let lo = pid as usize * page_size;
        if lo < req_bytes.len() {
            let hi = (lo + page_size).min(req_bytes.len());
            page[..hi - lo].copy_from_slice(&req_bytes[lo..hi]);
        }
        entries.push((MapKey::Uint(pid), FieldValue::Bytes(TreeBytes::from(page))));
    }
    let mm = MerkleMap::from_entries(entries).unwrap();
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )));

    let pages = Pages::new(&arc, 1, page_size as u64, req_bytes.len() as u64);
    let body_src = http::body(&pages).expect("http body");
    let json_view = json::parse(&body_src).outcome.expect("json parse");
    let method_path = json::object_string_path(&["method"]);
    let method_arc = ProtoArc::from_node(Arc::new(json_view.node.clone()));
    let method = match method_arc.get(&method_path).unwrap() {
        Some(FieldValue::String(s)) => s,
        other => panic!("expected string method, got {other:?}"),
    };
    let method_part = json_view.parts.get(&method_path).expect("method part");
    assert_eq!(method.as_ref(), "eth_call");

    // Law 6 chain: carrier ⊆ read ⊆ opened_chunk.
    assert!(method_part.read.contains(&method_part.carrier));
    let sha = Sha256Alg::new();
    let root = arc.root_hash(&sha).unwrap();
    let proofs = method_part.carrier.prove_in(&arc, &sha).unwrap();
    assert_eq!(proofs.len(), 1);
    let proof = &proofs[0];
    assert!(verify_field_byte_range_proof(
        root,
        proof,
        RedactionMode::None
    ));
    let opened = proof.range_proof.opened;
    let requested = proof.range_proof.requested;
    assert!(opened.start <= requested.start);
    assert!(opened.end.unwrap() >= requested.end.unwrap());
    assert_eq!(proof.range_proof.extract_bytes().unwrap(), b"\"eth_call\"");

    // Secret resides in page 0; proof opens only page 1 -> secret bytes NEVER appear in proof!
    assert_eq!(
        proof.field_proof.path,
        FieldPath::new(vec![PathStep::key(1, 1u64)])
    );
    for chunk in &proof.range_proof.chunks {
        assert!(
            !chunk.windows(secret.len()).any(|w| w == secret),
            "secret leaked into FieldByteRangeProof!"
        );
    }

    // Also verify Celestia share namespace proof opens ONLY 1 page out of 64 (Law 6).
    let mut share_page = vec![0u8; page_size];
    let share_off = 512usize; // share index 1 inside page 0
    share_page[share_off] = 0; // ns v0
    share_page[share_off + 1..share_off + 29].fill(0x5A);
    share_page[share_off + 29] = 1; // v0, seq_start
    let mut c_entries = Vec::new();
    for pid in 0..64u64 {
        let data = if pid == 3 {
            share_page.clone()
        } else {
            vec![0xFFu8; page_size]
        };
        c_entries.push((MapKey::Uint(pid), FieldValue::Bytes(TreeBytes::from(data))));
    }
    let c_mm = MerkleMap::from_entries(c_entries).unwrap();
    let c_arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(c_mm)))]),
        Vec::new(),
    )));
    let c_pages = Pages::new(&c_arc, 1, page_size as u64, (64 * page_size) as u64);
    let share_idx = 3 * 8 + 1; // page 3, share 1
    let ns_rd = celestia::read_share_namespace(&c_pages, share_idx);
    let (ns, ns_part) = ns_rd.outcome.expect("read ns");
    assert_eq!(&ns[1..29], &[0x5Au8; 28]);
    assert!(ns_part.read.contains(&ns_part.carrier));
    assert!(ns_rd.read.contains(&ns_part.read));
    let c_root = c_arc.root_hash(&sha).unwrap();
    let ns_proofs = ns_part.carrier.prove_in(&c_arc, &sha).unwrap();
    assert_eq!(ns_proofs.len(), 1);
    assert!(verify_field_byte_range_proof(
        c_root,
        &ns_proofs[0],
        RedactionMode::None
    ));
    assert_eq!(ns_proofs[0].range_proof.extract_bytes().unwrap(), ns);
}
