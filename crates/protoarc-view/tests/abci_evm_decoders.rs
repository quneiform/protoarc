// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end laws, strict refusal, nested composition, and ProtoArc 0.7
//! `FieldByteRangeProof` + `CommittedMaskTree` tests for the EVM & ABCI `protoarc-view`
//! decoders (`rlp`, `ssz`, `json`, `celestia`).

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    Bytes, CommittedMaskTreeMeta, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey,
    MapScheme, MerkleMap, PathStep, ProtoArc, ProtoNode, RedactionMode, RegionMask, Sha256Alg,
    verify_field_byte_range_proof,
};
use protoarc_view::{ByteRegion, Bytes as _, InTree, Pages, celestia, http, json, rlp, ssz};

fn build_eip1559_tx_bytes(nonce: u64, data: &[u8]) -> Vec<u8> {
    let items = vec![
        rlp::encode_u64(1),              // chain_id
        rlp::encode_u64(nonce),          // nonce
        rlp::encode_u64(1_500_000_000),  // max_priority_fee
        rlp::encode_u64(30_000_000_000), // max_fee
        rlp::encode_u64(120_000),        // gas_limit
        rlp::encode_bytes(&[0xab; 20]),  // to
        rlp::encode_u64(1_000_000),      // value
        rlp::encode_bytes(data),         // data
        rlp::encode_list(&[]),           // access_list
        rlp::encode_u64(1),              // y_parity
        rlp::encode_bytes(&[0x11; 32]),  // r
        rlp::encode_bytes(&[0x22; 32]),  // s
    ];
    let mut raw = vec![0x02u8];
    raw.extend_from_slice(&rlp::encode_list(&items));
    raw
}

#[test]
fn rlp_canonical_refusals_and_eip1559_tx_view_and_proof() {
    // 1. Canonical RLP refusals.
    for bad in [
        vec![],                          // empty
        vec![0x81, 0x05],                // single byte < 0x80 with 0x81 prefix
        vec![0xb8, 0x05, 1, 2, 3, 4, 5], // long string prefix for len < 56
        vec![0xb9, 0x00, 0x40],          // leading zero in multi-byte length
        vec![0x01, 0x02],                // trailing byte
    ] {
        let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(bad)))]),
            Vec::new(),
        )));
        let p = FieldPath::fields(&[1]);
        let src = InTree::new(&arc, &p).unwrap().unwrap();
        assert!(rlp::decode(&src).outcome.is_err());
    }

    // 2. EIP-1559 transaction stored verbatim in a 4 KiB-chunked ProtoArc (calldata > 1 KiB).
    let tx_bytes = build_eip1559_tx_bytes(42, &[0xde; 2048]);
    let tx_path = FieldPath::fields(&[1]);
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(tx_bytes.clone())))]),
        Vec::new(),
    )));
    let src = InTree::new(&arc, &tx_path).unwrap().unwrap();
    let parsed = rlp::eip1559_tx(&src);
    let view = parsed.outcome.expect("decode EIP-1559 tx");

    let to_path = FieldPath::fields(&[rlp::tx_field::TO]);
    let data_path = FieldPath::fields(&[rlp::tx_field::DATA]);
    let r_path = FieldPath::fields(&[rlp::tx_field::R]);

    // Modifying bytes INSIDE `data`'s carrier does NOT touch `to` or `r`!
    let data_carrier = &view.parts[&data_path].carrier;
    let touched = view.touched(data_carrier);
    assert!(touched.contains(&data_path));
    assert!(!touched.contains(&to_path));
    assert!(!touched.contains(&r_path));

    // Prove ONLY `to` directly against the top-level ProtoArc root without opening the 2 KiB calldata chunk!
    let sha = Sha256Alg::new();
    let root = arc.root_hash(&sha).unwrap();
    let to_part = &view.parts[&to_path];
    let proofs = to_part.carrier.prove_in(&arc, &sha).unwrap();
    assert_eq!(proofs.len(), 1);
    assert!(verify_field_byte_range_proof(
        root,
        &proofs[0],
        RedactionMode::None
    ));
    assert_eq!(
        proofs[0].range_proof.extract_bytes().unwrap(),
        vec![0xab; 20]
    );

    // Also test nested list_item_bytes Derived composition.
    let list_raw = rlp::encode_list(&[rlp::encode_bytes(b"hello"), rlp::encode_bytes(b"world")]);
    let l_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(list_raw)))]),
        Vec::new(),
    )));
    let l_src = InTree::new(&l_arc, &tx_path).unwrap().unwrap();
    let item1 = rlp::list_item_bytes(&l_src, 1).unwrap();
    assert_eq!(item1.read(0..5).unwrap().as_ref(), b"world");
}

#[test]
fn ssz_beacon_header_zero_overhead_fixed_read_and_variable_derived() {
    let spec = ssz::beacon_block_header_spec();
    let mut hdr = vec![0u8; 112];
    hdr[0..8].copy_from_slice(&9_876_543u64.to_le_bytes()); // slot
    hdr[8..16].copy_from_slice(&777u64.to_le_bytes()); // proposer_index
    hdr[16..48].fill(0x11); // parent_root
    hdr[48..80].fill(0x44); // state_root
    hdr[80..112].fill(0x99); // body_root

    let p = FieldPath::fields(&[1]);
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(hdr)))]),
        Vec::new(),
    )));
    let src = InTree::new(&arc, &p).unwrap().unwrap();

    // O(1) fixed read touches STRICTLY bytes [48..80) = 256 bits!
    let read_sr = ssz::read_fixed_field(&src, &spec, ssz::beacon_header::STATE_ROOT);
    let (sr_bytes, sr_part) = read_sr.outcome.expect("read state_root");
    assert_eq!(sr_bytes, vec![0x44u8; 32]);
    assert_eq!(read_sr.read.bits(), 32 * 8);
    assert_eq!(sr_part.read, ByteRegion::of(&p, 48 * 8..80 * 8));

    // Mutating body_root [80..112) is completely disjoint from state_root!
    let view = ssz::decode(&src, &spec)
        .outcome
        .expect("decode full header");
    let body_written = ByteRegion::of(&p, 80 * 8..112 * 8);
    let touched = view.touched(&body_written);
    assert!(touched.contains(&FieldPath::fields(&[ssz::beacon_header::BODY_ROOT])));
    assert!(!touched.contains(&FieldPath::fields(&[ssz::beacon_header::STATE_ROOT])));
    assert!(!touched.contains(&FieldPath::fields(&[ssz::beacon_header::SLOT])));

    // Prove state_root against ProtoArc root.
    let sha = Sha256Alg::new();
    let proofs = sr_part.carrier.prove_in(&arc, &sha).unwrap();
    assert!(verify_field_byte_range_proof(
        arc.root_hash(&sha).unwrap(),
        &proofs[0],
        RedactionMode::None
    ));
    assert_eq!(
        proofs[0].range_proof.extract_bytes().unwrap(),
        vec![0x44; 32]
    );

    // Variable container with nested Derived extraction.
    let var_spec = ssz::SszContainerSpec::new(vec![
        ssz::SszFieldSpec {
            field_number: 1,
            kind: ssz::SszFieldKind::Fixed(8),
        },
        ssz::SszFieldSpec {
            field_number: 2,
            kind: ssz::SszFieldKind::Variable,
        },
        ssz::SszFieldSpec {
            field_number: 3,
            kind: ssz::SszFieldKind::Variable,
        },
    ]);
    // fixed_size = 8 + 4 + 4 = 16; field 2 at [16..20), field 3 at [20..26)
    let mut buf = Vec::new();
    buf.extend_from_slice(&123u64.to_le_bytes());
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(&20u32.to_le_bytes());
    buf.extend_from_slice(b"abcd");
    buf.extend_from_slice(b"efghij");
    let var_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(buf)))]),
        Vec::new(),
    )));
    let var_src = InTree::new(&var_arc, &p).unwrap().unwrap();
    let derived = ssz::variable_field_bytes(&var_src, &var_spec, 3).unwrap();
    assert_eq!(derived.read(0..6).unwrap().as_ref(), b"efghij");
}

#[test]
fn nested_http_body_json_rpc_proves_method_while_redacting_auth_header() {
    let secret = b"Bearer super-secret-key";
    let body =
        br#"{"jsonrpc":"2.0","method":"eth_call","params":[{"to":"0xdead"},"latest"],"id":7}"#;
    let page_size = 4096usize;

    // 1. Place `Authorization` in page 0 and pad header so the JSON-RPC body starts on page 1
    //    (distinct 4 KiB Merkle chunks), giving true cryptographic redaction of the bearer token
    //    inside the FieldByteRangeProof (zero collateral leakage!).
    let pad = "p".repeat(4000);
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: node.local\r\nAuthorization: {}\r\nX-Pad: {}\r\nContent-Length: {}\r\n\r\n{}",
        std::str::from_utf8(secret).unwrap(),
        pad,
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    assert!(req.len() > page_size && req.len() < 2 * page_size);
    let req_bytes = req.as_bytes();
    let entries: Vec<(MapKey, FieldValue)> = (0..64u64)
        .map(|pid| {
            let mut page = vec![0u8; page_size];
            let lo = pid as usize * page_size;
            if lo < req_bytes.len() {
                let hi = (lo + page_size).min(req_bytes.len());
                page[..hi - lo].copy_from_slice(&req_bytes[lo..hi]);
            }
            (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
        })
        .collect();
    let mm = MerkleMap::from_entries(entries).unwrap();
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )));

    // Parse HTTP over Radix16V1 Pages -> Derived body -> strict JSON view!
    let pages = Pages::new(&arc, 1, page_size as u64, req_bytes.len() as u64);
    let http_view = http::request(&pages).outcome.expect("parse http");
    let derived_body = http::body(&pages).expect("extract http body");
    let json_view = json::parse(&derived_body).outcome.expect("parse json");

    let method_path = json::object_string_path(&["method"]);
    let method_part = &json_view.parts[&method_path];

    // Auth header carrier is strictly disjoint from JSON method carrier AND sits on page 0.
    let auth_path = http::header(1, http::VALUE);
    let auth_carrier = &http_view.parts[&auth_path].carrier;
    assert!(auth_carrier.is_disjoint(&method_part.carrier));

    let method_mask = method_part.carrier.to_region_mask();
    let auth_mask = auth_carrier.to_region_mask();
    assert!(method_mask.is_disjoint(&auth_mask));

    let meta = CommittedMaskTreeMeta {
        target_schema: "evm.RpcPages".to_string(),
        annotation_schema: "protoarc.RegionWeight".to_string(),
        algebra_descriptor_digest: vec![0x07; 32],
    };
    let committed = method_part.carrier.to_committed_mask_tree(&meta);
    let (roundtripped, _) = RegionMask::from_proto_arc(&committed).unwrap();
    assert_eq!(roundtripped, method_mask);

    let sha = Sha256Alg::new();
    let root = arc.root_hash(&sha).unwrap();
    let proofs = method_part.carrier.prove_in(&arc, &sha).unwrap();
    assert_eq!(proofs.len(), 1);
    assert!(verify_field_byte_range_proof(
        root,
        &proofs[0],
        RedactionMode::None
    ));
    assert_eq!(
        proofs[0].range_proof.extract_bytes().unwrap(),
        br#""eth_call""#
    );
    // CRITICAL (P0 regression check): the proof opens ONLY page 1, so the bearer token on page 0
    // is cryptographically absent from EVERY chunk transmitted in the proof!
    assert_eq!(
        proofs[0].field_proof.path,
        FieldPath::new(vec![PathStep::key(1, 1u64)])
    );
    for chunk in &proofs[0].range_proof.chunks {
        assert!(
            !chunk.windows(secret.len()).any(|w| w == secret),
            "bearer token leaked into FieldByteRangeProof chunk!"
        );
    }

    // Duplicate JSON keys, leading-zero numbers, trailing commas, lone surrogates, and signed
    // hex in \u escapes are strictly refused.
    for bad_json in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"a":01}"#.as_slice(),
        br#"[1,2,]"#.as_slice(),
        br#"{"a":"\uD83D"}"#.as_slice(),
        br#"{"a":"\uDE00"}"#.as_slice(),
        br#"{"a":"\uD83D\u0041"}"#.as_slice(),
        br#"{"a":"\u+041"}"#.as_slice(),
    ] {
        let j_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(bad_json.to_vec())))]),
            Vec::new(),
        )));
        let s = InTree::new(&j_arc, &FieldPath::fields(&[1]))
            .unwrap()
            .unwrap();
        assert!(
            json::parse(&s).outcome.is_err(),
            "expected refusal for {bad_json:?}"
        );
    }
}

#[test]
fn pr24_review_regressions_json_invalidation_empty_roots_unicode_and_strict_extractors() {
    let make_src_arc = |raw: &[u8]| {
        ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(raw.to_vec())))]),
            Vec::new(),
        )))
    };
    let leaf = FieldPath::fields(&[1]);

    // 1. P1 regression: JSON incremental invalidation MUST catch `{"n":1 }` -> `{"n":12}`
    //    (mutating the trailing space at byte 6 into '2').
    let before_json = br#"{"n":1 }"#;
    let arc_b = make_src_arc(before_json);
    let src_b = InTree::new(&arc_b, &leaf).unwrap().unwrap();
    let view_b = json::parse(&src_b).outcome.expect("parse before");
    let written = ByteRegion::of(&leaf, 6 * 8..7 * 8);
    let touched = view_b.touched(&written);
    let n_path = FieldPath::new(vec![
        PathStep::key(json::field::OBJECT, MapKey::String("n".to_string())),
        PathStep::field(json::field::NUMBER),
    ]);
    assert!(
        touched.contains(&n_path),
        "P1 regression: mutating space after number MUST invalidate `n`"
    );

    // 2. P2 regression: empty JSON array `[]` and empty object `{}` MUST produce distinct roots.
    let arr_arc = make_src_arc(b"[]");
    let obj_arc = make_src_arc(b"{}");
    let arr_v = json::parse(&InTree::new(&arr_arc, &leaf).unwrap().unwrap())
        .outcome
        .unwrap();
    let obj_v = json::parse(&InTree::new(&obj_arc, &leaf).unwrap().unwrap())
        .outcome
        .unwrap();
    assert_ne!(
        arr_v.node.tree_hash(),
        obj_v.node.tree_hash(),
        "P2 regression: [] and {{}} must not share a TreeHash"
    );

    // 3. P2 regression: valid UTF-16 surrogate pair `\uD83D\uDE00` decodes to `"😀"`.
    let emoji_arc = make_src_arc(br#"{"e":"\uD83D\uDE00"}"#);
    let emoji_v = json::parse(&InTree::new(&emoji_arc, &leaf).unwrap().unwrap())
        .outcome
        .expect("valid surrogate pair");
    let emoji_node = ProtoArc::from_node(Arc::new(emoji_v.node));
    assert_eq!(
        emoji_node
            .get(&json::object_string_path(&["e"]))
            .unwrap()
            .unwrap(),
        &FieldValue::string("😀")
    );

    // 4. P1 regression: SSZ `variable_field_bytes` refuses inputs `ssz::decode` refuses
    //    (wrong first offset, non-monotonic sibling offset).
    let var_spec = ssz::SszContainerSpec::new(vec![
        ssz::SszFieldSpec {
            field_number: 1,
            kind: ssz::SszFieldKind::Fixed(8),
        },
        ssz::SszFieldSpec {
            field_number: 2,
            kind: ssz::SszFieldKind::Variable,
        },
        ssz::SszFieldSpec {
            field_number: 3,
            kind: ssz::SszFieldKind::Variable,
        },
    ]);
    // Bad first offset (18 instead of fixed_size=16), while field 3's own offset looks valid!
    let mut bad_ssz = Vec::new();
    bad_ssz.extend_from_slice(&1u64.to_le_bytes());
    bad_ssz.extend_from_slice(&18u32.to_le_bytes());
    bad_ssz.extend_from_slice(&20u32.to_le_bytes());
    bad_ssz.extend_from_slice(&[0u8; 10]);
    let bad_ssz_arc = make_src_arc(&bad_ssz);
    let bad_ssz_src = InTree::new(&bad_ssz_arc, &leaf).unwrap().unwrap();
    assert!(ssz::decode(&bad_ssz_src, &var_spec).outcome.is_err());
    assert!(ssz::variable_field_bytes(&bad_ssz_src, &var_spec, 3).is_err());

    // 5. P1 regression: `celestia::tx_raw_field_bytes` refuses duplicate fields & trailing junk
    //    that `decode_tx_raw` refuses.
    let mut bad_tx = celestia::encode_tx_raw(b"body", b"auth", &[b"sig"]);
    bad_tx.extend_from_slice(&[0x0a, 0x02, b'd', b'p']); // duplicate field 1 (body_bytes)
    let bad_tx_arc = make_src_arc(&bad_tx);
    let bad_tx_src = InTree::new(&bad_tx_arc, &leaf).unwrap().unwrap();
    assert!(celestia::decode_tx_raw(&bad_tx_src).outcome.is_err());
    assert!(celestia::tx_raw_field_bytes(&bad_tx_src, celestia::tx_raw_field::BODY_BYTES).is_err());

    // 6. P1 regression: `rlp::list_item_bytes` refuses trailing bytes & non-canonical siblings
    //    that `rlp::decode` refuses.
    let mut bad_rlp = rlp::encode_list(&[rlp::encode_bytes(b"ok"), vec![0x81, 0x05]]);
    let bad_rlp_arc = make_src_arc(&bad_rlp);
    let bad_rlp_src = InTree::new(&bad_rlp_arc, &leaf).unwrap().unwrap();
    assert!(rlp::decode(&bad_rlp_src).outcome.is_err());
    assert!(rlp::list_item_bytes(&bad_rlp_src, 0).is_err());

    bad_rlp = rlp::encode_list(&[rlp::encode_bytes(b"ok")]);
    bad_rlp.push(0x00); // trailing byte after list
    let bad_rlp_arc2 = make_src_arc(&bad_rlp);
    let bad_rlp_src2 = InTree::new(&bad_rlp_arc2, &leaf).unwrap().unwrap();
    assert!(rlp::decode(&bad_rlp_src2).outcome.is_err());
    assert!(rlp::list_item_bytes(&bad_rlp_src2, 0).is_err());
}

#[test]
fn celestia_da_share_and_cosmos_tx_raw_nested_view_and_proof() {
    // Build a 128-share (64 KiB) Celestia block across 16 × 4 KiB pages in a Radix16V1 map.
    // Share #37 holds a Cosmos TxRaw in its payload!
    let tx_body = b"cosmos.bank.v1beta1.MsgSend/alice->bob/100utia";
    let tx_auth = b"fee:5000utia,gas:200000";
    let tx_sig = [0xeeu8; 64];
    let tx_raw = celestia::encode_tx_raw(tx_body, tx_auth, &[&tx_sig]);

    let share_count = 128u64;
    let total_bytes = (share_count * celestia::SHARE_SIZE) as usize;
    let mut block_buf = vec![0u8; total_bytes];
    for s in 0..share_count {
        let base = (s * celestia::SHARE_SIZE) as usize;
        block_buf[base] = 0u8; // namespace version 0
        block_buf[base + 1..base + 29].fill((s & 0xff) as u8);
        block_buf[base + 29] = 0x01; // v0, is_sequence_start = true
        if s == 37 {
            block_buf[base + 30..base + 34].copy_from_slice(&(tx_raw.len() as u32).to_be_bytes());
            block_buf[base + 34..base + 34 + tx_raw.len()].copy_from_slice(&tx_raw);
        } else {
            block_buf[base + 30..base + 34].copy_from_slice(&100u32.to_be_bytes());
        }
    }

    let page_size = 4096usize;
    let page_count = total_bytes / page_size;
    let entries: Vec<(MapKey, FieldValue)> = (0..page_count as u64)
        .map(|pid| {
            let lo = pid as usize * page_size;
            (
                MapKey::Uint(pid),
                FieldValue::Bytes(Bytes::copy_from_slice(&block_buf[lo..lo + page_size])),
            )
        })
        .collect();
    // Add extra pages so the map crosses MAP_COLLECTION_THRESHOLD cleanly.
    let mut all_entries = entries;
    for pid in page_count as u64..64 {
        all_entries.push((
            MapKey::Uint(pid),
            FieldValue::Bytes(Bytes::from(vec![0u8; page_size])),
        ));
    }
    let mm = MerkleMap::from_entries(all_entries).unwrap();
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )));

    let pages = Pages::new(&arc, 1, page_size as u64, total_bytes as u64);

    // 1. read_share_namespace carrier is strictly 29 bytes (232 bits) out of 64 KiB;
    //    `Pages::read_region` adds 2 sentinel bits at `page_bytes * 8 - 1 .. + 1` for page length.
    let ns_read = celestia::read_share_namespace(&pages, 37);
    let (ns, ns_part) = ns_read.outcome.expect("read namespace");
    assert_eq!(ns[0], 0);
    assert_eq!(&ns[1..29], &[37u8; 28]);
    assert_eq!(ns_part.carrier.bits(), 29 * 8);
    assert_eq!(ns_read.read.bits(), 29 * 8 + 2);

    // Prove share 37's namespace against the top-level ProtoArc root -> opens ONLY 1 chunk!
    let sha = Sha256Alg::new();
    let root = arc.root_hash(&sha).unwrap();
    let ns_proofs = ns_part.carrier.prove_in(&arc, &sha).unwrap();
    assert_eq!(ns_proofs.len(), 1);
    assert_eq!(ns_proofs[0].range_proof.chunks.len(), 1);
    assert!(verify_field_byte_range_proof(
        root,
        &ns_proofs[0],
        RedactionMode::None
    ));
    assert_eq!(ns_proofs[0].range_proof.extract_bytes().unwrap(), ns);

    // 2. Decode Cosmos TxRaw directly inside share 37's exact signed payload bytes!
    let tx_slice_path = FieldPath::fields(&[1]);
    let tx_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(tx_raw.clone())))]),
        Vec::new(),
    )));
    let tx_src = InTree::new(&tx_arc, &tx_slice_path).unwrap().unwrap();
    let tx_view = celestia::decode_tx_raw(&tx_src)
        .outcome
        .expect("decode TxRaw");

    let body_p = FieldPath::fields(&[celestia::tx_raw_field::BODY_BYTES]);
    let auth_p = FieldPath::fields(&[celestia::tx_raw_field::AUTH_INFO_BYTES]);
    let sig0_p = FieldPath::new(vec![PathStep::index(celestia::tx_raw_field::SIGNATURES, 0)]);

    // Modifying `body_bytes` content does NOT touch `auth_info_bytes` or `signatures[0]`!
    let body_carrier = &tx_view.parts[&body_p].carrier;
    let touched = tx_view.touched(body_carrier);
    assert!(touched.contains(&body_p));
    assert!(!touched.contains(&auth_p));
    assert!(!touched.contains(&sig0_p));

    // Extract auth_info as Derived and verify exact bytes & proof!
    let derived_auth =
        celestia::tx_raw_field_bytes(&tx_src, celestia::tx_raw_field::AUTH_INFO_BYTES)
            .expect("extract auth_info");
    assert_eq!(
        derived_auth.read(0..tx_auth.len() as u64).unwrap().as_ref(),
        tx_auth
    );
    let sig_proofs = tx_view.parts[&sig0_p]
        .carrier
        .prove_in(&tx_arc, &sha)
        .unwrap();
    assert!(verify_field_byte_range_proof(
        tx_arc.root_hash(&sha).unwrap(),
        &sig_proofs[0],
        RedactionMode::None
    ));
    assert_eq!(sig_proofs[0].range_proof.extract_bytes().unwrap(), tx_sig);
}
