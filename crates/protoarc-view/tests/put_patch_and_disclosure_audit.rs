// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests tying `protoarc-view::put_patch` (minimal `PatchTree` `PFD2` byte patches
//! from derived-field edits) and `ExposureTracker::audit_byte_range_proofs` (three-region
//! Carrier / Read / Opened disclosure accounting) together over HTTP + JSON-RPC + SSZ.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    Bytes, ExposureTracker, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme,
    MerkleMap, ProtoArc, ProtoNode, RedactionMode, Sha256Alg, verify_field_byte_range_proof,
};
use protoarc_view::{InTree, Pages, http, json, put_patch, ssz};

#[test]
fn put_patch_lowers_derived_http_and_ssz_edits_into_minimal_pfd2_byte_patches() {
    // 1. SSZ BeaconBlockHeader (112 B) -> editing 32-byte `state_root` via `put_patch` emits a
    //    32-byte PFD2 ByteOverwrite (NOT a 112-byte whole-blob FieldDiff!) with an exact inverse.
    let spec = ssz::beacon_block_header_spec();
    let mut hdr = vec![0x11u8; 112];
    hdr[48..80].fill(0xAA);
    let leaf = FieldPath::fields(&[1]);
    let arc0 = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(hdr)))]),
        Vec::new(),
    )));
    let root0 = arc0.tree_hash();

    let new_state_root = [0xBBu8; 32];
    let (arc1, patch) = put_patch(
        &arc0,
        &leaf,
        |src| ssz::decode(src, &spec),
        &FieldPath::fields(&[ssz::beacon_header::STATE_ROOT]),
        &new_state_root,
    )
    .expect("put_patch state_root");

    let wire = patch.encode_pfd2().unwrap();
    assert!(
        wire.len() < 60,
        "PFD2 overwrite of 32-byte state_root should be < 60 B, got {} B",
        wire.len()
    );
    let (_, inverse) = arc0.fork_patch_with_inverse(&patch).unwrap();
    assert_eq!(arc1.fork_patch(&inverse).unwrap().tree_hash(), root0);

    // 2. HTTP request header edit via `put_patch` -> length-changing ByteSplice in PFD2!
    let req = b"GET /doc HTTP/1.1\r\nHost: shop\r\nX-Scope: read\r\n\r\n";
    let req_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from_static(req)))]),
        Vec::new(),
    )));
    let (req_arc2, hdr_patch) = put_patch(
        &req_arc,
        &leaf,
        |src| http::request(src),
        &http::header(1, http::VALUE),
        b"review-only",
    )
    .expect("put_patch HTTP header");
    let src2 = InTree::new(&req_arc2, &leaf).unwrap().unwrap();
    let v2 = http::request(&src2).outcome.unwrap();
    let v2_arc = ProtoArc::from_node(Arc::new(v2.node));
    assert_eq!(
        v2_arc.get(&http::header(1, http::VALUE)).unwrap().unwrap(),
        &FieldValue::Bytes(Bytes::from_static(b"review-only"))
    );
    assert!(hdr_patch.encode_pfd2().unwrap().len() < req.len());
}

#[test]
fn disclosure_audit_catches_same_page_http_bearer_leak_and_certifies_page_isolation() {
    let sha = Sha256Alg::new();
    let secret = b"Bearer super-secret-validator-token";
    let rpc_body = br#"{"jsonrpc":"2.0","method":"eth_call","id":1}"#;
    let page_size = 4096usize;

    let build_pages_arc = |req: &[u8]| {
        let entries: Vec<(MapKey, FieldValue)> = (0..64u64)
            .map(|pid| {
                let mut page = vec![0u8; page_size];
                let lo = pid as usize * page_size;
                if lo < req.len() {
                    let hi = (lo + page_size).min(req.len());
                    page[..hi - lo].copy_from_slice(&req[lo..hi]);
                }
                (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
            })
            .collect();
        let mm = MerkleMap::from_entries(entries).unwrap();
        ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            },
            BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
            Vec::new(),
        )))
    };

    // Case 1: Co-located on page 0 -> ProofDisclosureAudit MUST flag collateral_sensitive_bytes == secret.len()!
    let colocated_req = format!(
        "POST /rpc HTTP/1.1\r\nHost: node\r\nAuthorization: {}\r\nContent-Length: {}\r\n\r\n{}",
        std::str::from_utf8(secret).unwrap(),
        rpc_body.len(),
        std::str::from_utf8(rpc_body).unwrap()
    );
    let arc_coloc = build_pages_arc(colocated_req.as_bytes());
    let pages_coloc = Pages::new(&arc_coloc, 1, page_size as u64, colocated_req.len() as u64);
    let http_coloc = http::request(&pages_coloc).outcome.unwrap();
    let body_coloc = http::body(&pages_coloc).unwrap();
    let json_coloc = json::parse(&body_coloc).outcome.unwrap();
    let method_part = &json_coloc.parts[&json::object_string_path(&["method"])];
    let auth_mask = http_coloc.parts[&http::header(1, http::VALUE)]
        .carrier
        .to_region_mask();
    let proofs_coloc = method_part.carrier.prove_in(&arc_coloc, &sha).unwrap();

    let tracker = ExposureTracker::new();
    let audit_coloc = tracker.audit_byte_range_proofs(
        "auditor_plane",
        &method_part.carrier.to_region_mask(),
        &method_part.read.to_region_mask(),
        &proofs_coloc,
        &auth_mask,
        None,
    );
    assert!(
        audit_coloc.has_collateral_sensitive_leak(),
        "co-located bearer token MUST be flagged as a collateral sensitive leak!"
    );
    assert_eq!(audit_coloc.collateral_sensitive_bytes, secret.len() as u64);
    assert_eq!(audit_coloc.carrier_bytes, 10);
    assert_eq!(audit_coloc.opened_bytes, 4096);

    // Case 2: Page-isolated (Authorization on page 0, JSON body on page 1) -> ZERO collateral leak!
    let pad = "p".repeat(4000);
    let isolated_req = format!(
        "POST /rpc HTTP/1.1\r\nHost: node\r\nAuthorization: {}\r\nX-Pad: {}\r\nContent-Length: {}\r\n\r\n{}",
        std::str::from_utf8(secret).unwrap(),
        pad,
        rpc_body.len(),
        std::str::from_utf8(rpc_body).unwrap()
    );
    let arc_iso = build_pages_arc(isolated_req.as_bytes());
    let root_iso = arc_iso.root_hash(&sha).unwrap();
    let pages_iso = Pages::new(&arc_iso, 1, page_size as u64, isolated_req.len() as u64);
    let http_iso = http::request(&pages_iso).outcome.unwrap();
    let body_iso = http::body(&pages_iso).unwrap();
    let json_iso = json::parse(&body_iso).outcome.unwrap();
    let method_part_iso = &json_iso.parts[&json::object_string_path(&["method"])];
    let auth_mask_iso = http_iso.parts[&http::header(1, http::VALUE)]
        .carrier
        .to_region_mask();
    let proofs_iso = method_part_iso.carrier.prove_in(&arc_iso, &sha).unwrap();
    assert!(verify_field_byte_range_proof(
        root_iso,
        &proofs_iso[0],
        RedactionMode::None
    ));

    let audit_iso = tracker.audit_byte_range_proofs(
        "auditor_plane",
        &method_part_iso.carrier.to_region_mask(),
        &method_part_iso.read.to_region_mask(),
        &proofs_iso,
        &auth_mask_iso,
        None,
    );
    assert!(!audit_iso.has_collateral_sensitive_leak());
    assert_eq!(audit_iso.collateral_sensitive_bytes, 0);
    assert_eq!(audit_iso.carrier_bytes, 10);
    assert_eq!(audit_iso.opened_bytes, 4096);
}
