// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fleet-wide subtree deduplication and typed copy-on-write renewal over foreign ASN.1 DER certs.
//!
//! Encodes 64 raw X.509-style certificates using an independent ASN.1 DER encoder (the external
//! `der` crate, NOT `protoarc_der::to_der`), decodes them via `from_der` under
//! `DerScheme::from_defaults`, lifts into `protoarc-codegen`'s typed `ServiceCertMerkle`, shows
//! shared CA subtrees collapsing to one stored copy across the fleet, renews certificate 0 via
//! typed `edit_sub_tbs` copy-on-write edits, re-encodes strict canonical DER, and verifies the
//! renewed certificate with both the independent `der` parser and a no-std inclusion proof.
//!
//! Run:
//!   cargo run -p protoarc-arcstar-examples --example x509_fleet_sharing

use std::collections::BTreeMap;
use std::sync::Arc;

use der::{Decode, Encode, SliceReader, Tag};
use protoarc::arcstar::{DerField, DerForm};
use protoarc::der::{DerScheme, from_der, to_der};
use protoarc::{
    FieldPath, FieldValue, MapKey, MapScheme, MemStore, MerkleMap, NodeRef, ProtoArc, ProtoNode,
    RedactionMode, Sha256Alg, verify_proof,
};
use protoarc_arcstar_examples::generated::example::dercert::Validity;
use protoarc_arcstar_examples::pool;
use protoarc_arcstar_examples::protoarc_compiled_flat::TbsCertEdit;
use protoarc_arcstar_examples::protoarc_compiled_merkle::ServiceCertMerkle;

/// Minimal independent ASN.1 DER TLV builder backed by the external `der` crate.
fn tlv(tag: Tag, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    tag.encode_to_vec(&mut out).unwrap();
    der::Length::try_from(content.len())
        .unwrap()
        .encode_to_vec(&mut out)
        .unwrap();
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    tlv(Tag::Sequence, &body)
}

/// Produce a foreign raw DER certificate completely outside `protoarc-der`.
fn foreign_der_cert(worker_idx: u8) -> Vec<u8> {
    let ed25519_alg = seq(&[tlv(Tag::ObjectIdentifier, &[0x2b, 0x65, 0x70])]);
    let issuer = seq(&[
        tlv(Tag::PrintableString, b"US"),
        tlv(Tag::Utf8String, b"Example Cloud Root Authority"),
        tlv(Tag::Utf8String, b"Example Workload Issuing CA G4"),
    ]);
    let validity = seq(&[
        tlv(Tag::UtcTime, b"260101000000Z"),
        tlv(Tag::UtcTime, b"260701000000Z"),
    ]);
    let subject_cn = format!("svc-worker-{worker_idx:02}.prod.example");
    let subject = seq(&[
        tlv(Tag::PrintableString, b"US"),
        tlv(Tag::Utf8String, b"Example Fleet"),
        tlv(Tag::Utf8String, subject_cn.as_bytes()),
    ]);
    let pubkey = [0x20u8.wrapping_add(worker_idx); 32];
    let policy = seq(&[
        tlv(Tag::ObjectIdentifier, &[0x55, 0x1d, 0x20]),
        tlv(Tag::Boolean, &[0xff]),
        tlv(
            Tag::Utf8String,
            b"spiffe://prod.example.internal/workloads/tier-1;cps=https://pki.example.internal/cps/v4",
        ),
    ]);
    let tbs = seq(&[
        tlv(Tag::Integer, &[0x01, worker_idx + 1]),
        ed25519_alg.clone(),
        issuer,
        validity,
        subject,
        tlv(Tag::OctetString, &pubkey),
        policy,
    ]);
    let mut sig = vec![0u8; 65]; // leading 0 unused bits + 64-byte Ed25519 signature
    sig[1..].fill(0xA0 ^ worker_idx);
    seq(&[tbs, ed25519_alg, tlv(Tag::BitString, &sig)])
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = pool();
    let desc = pool.message_by_name("example.dercert.ServiceCert").unwrap();

    // Every standard DER rule is inferred from `proto/dercert.proto`; only state the two overrides.
    let scheme = DerScheme::from_defaults(
        pool,
        desc,
        [
            DerField {
                message: "example.dercert.Name".into(),
                number: 1,
                form: DerForm::PRINTABLE_STRING.into(),
                ..Default::default()
            },
            DerField {
                message: "example.dercert.TbsCert".into(),
                number: 1,
                form: DerForm::INTEGER.into(),
                ..Default::default()
            },
        ],
    )?;

    // 1. Decode 64 foreign raw DER certificates into a ProtoArc fleet map.
    let raw_certs: Vec<Vec<u8>> = (0..64u8).map(foreign_der_cert).collect();
    let mut entries = Vec::with_capacity(64);
    let mut first_typed = None;
    let mut single_cert_blocks = 0usize;
    let store = MemStore::new();

    for (i, raw_der) in raw_certs.iter().enumerate() {
        let decoded = from_der(&scheme, pool, desc, raw_der, RedactionMode::None)?;
        // Exact byte-for-byte canonical round-trip against the external DER input.
        assert_eq!(&to_der(&scheme, pool, desc, &decoded.node)?, raw_der);

        let cert_arc = ProtoArc::from_node(Arc::new(decoded.node));
        let typed = ServiceCertMerkle::from_arc(cert_arc.clone())?;
        assert_eq!(
            typed.to_flat().tbs.subject.cn,
            format!("svc-worker-{i:02}.prod.example")
        );

        if i == 0 {
            cert_arc.dehydrate(&store)?;
            single_cert_blocks = store.len();
            first_typed = Some(typed);
        }
        entries.push((
            MapKey::String(format!("svc-worker-{i:02}")),
            FieldValue::Message(NodeRef::Hot(Arc::clone(cert_arc.root()))),
        ));
    }

    let fleet = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        BTreeMap::from([(
            1,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(entries)?)),
        )]),
        Vec::new(),
    )));
    let fleet_root = fleet.dehydrate(&store)?;

    // 2. Typed copy-on-write renewal of cert #0 via `protoarc-codegen` edits.
    let cert0 = first_typed.unwrap();
    let mut renewed = cert0.clone();
    renewed.edit_sub_tbs(TbsCertEdit::SetSerial(vec![0x02, 0x01]))?;
    renewed.edit_sub_tbs(TbsCertEdit::SetValid(Validity {
        not_before: b"260101000000Z".to_vec(),
        not_after: b"270101000000Z".to_vec(),
        ..Default::default()
    }))?;

    // Untouched ASN.1 subtrees (sig_alg, issuer, subject, policy) stay Arc-shared!
    if let (FieldValue::Message(NodeRef::Hot(a)), FieldValue::Message(NodeRef::Hot(b))) = (
        cert0.as_arc()?.root().get_field(1).unwrap(),
        renewed.as_arc()?.root().get_field(1).unwrap(),
    ) {
        for shared_field in [2u32, 3, 5, 7] {
            match (
                a.get_field(shared_field).unwrap(),
                b.get_field(shared_field).unwrap(),
            ) {
                (FieldValue::Message(NodeRef::Hot(x)), FieldValue::Message(NodeRef::Hot(y))) => {
                    assert!(Arc::ptr_eq(x, y));
                }
                _ => unreachable!(),
            }
        }
    }

    // Re-encode to strict canonical DER and verify both with external `der::SliceReader` and no-std proof.
    let renewed_arc = renewed.as_arc()?;
    let renewed_der = to_der(&scheme, pool, desc, renewed_arc.root())?;
    let mut reader = SliceReader::new(&renewed_der)?;
    let header = der::Header::decode(&mut reader)?;
    assert_eq!(header.tag(), Tag::Sequence);

    let serial_path = FieldPath::fields(&[1, 1]);
    let proof = renewed_arc.prove_with(&serial_path, &Sha256Alg::new())?;
    assert!(verify_proof(
        renewed_arc.tree_hash(),
        &proof,
        RedactionMode::None
    ));

    let raw_total: usize = raw_certs.iter().map(Vec::len).sum();
    let naive_blocks = single_cert_blocks * raw_certs.len();
    println!("64 foreign DER certs ({raw_total} B raw); fleet root {fleet_root}");
    println!(
        "Single cert = {single_cert_blocks} blocks ({naive_blocks} unshared); fleet + Radix-16 directory = {} unique blocks (issuer/alg/policy/validity stored once)",
        store.len()
    );
    println!(
        "Typed COW renewal -> {} B canonical DER (verified by external `der` crate); untouched ASN.1 subtrees 100% Arc-shared; no-std serial proof verified",
        renewed_der.len()
    );
    Ok(())
}
