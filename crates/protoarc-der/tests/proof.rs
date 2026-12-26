// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One field of a certificate, proven against the certificate's root.

mod common;

use std::iter;
use std::sync::Arc;
use std::time::Instant;

use common::{X509, corpus, value};
use protoarc_arcstar::Step::{Field as F, Index as I};
use protoarc_arcstar::field_proof_size;
use protoarc_tree::proof::verify_proof;
use protoarc_tree::{
    FieldPath, FieldValue, PathStep, ProofValue, ProtoArc, RedactionMode, Sha256Alg,
};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::*;

const KEY_ID: [u8; 3] = [0x55, 0x1d, 0x0e];

/// Minimum, median and maximum.
fn spread<T: PartialOrd + Copy>(mut all: Vec<T>) -> [T; 3] {
    all.sort_by(|a, b| a.partial_cmp(b).expect("ordered"));
    [all[0], all[all.len() / 2], all[all.len() - 1]]
}

#[test]
fn subject_key_identifier_is_proven() {
    let x509 = X509::new();
    let certs = corpus();
    let (mut sizes, mut hashing) = (Vec::new(), Vec::new());
    let (mut proving, mut verifying) = (Vec::new(), Vec::new());
    // The first one twice: the first proof of a process is slower, so it is not measured.
    let all = certs.iter().enumerate().map(|cert| (true, cert));
    for (measured, (n, der)) in iter::once((false, (0, &certs[0]))).chain(all) {
        let node = x509.decode(der).expect("decodes").node;
        let id = FieldValue::bytes(KEY_ID);
        let is_key_id = |k: &u32| value(&node, &[F(1), F(10), F(1), I(*k), F(1)]) == Some(&id);
        let (_, cert) = X509Certificate::from_der(der).expect("x509-parser reads it");
        let count = cert.tbs_certificate.extensions().len() as u32;
        let Some(k) = (0..count).find(is_key_id) else {
            continue;
        };
        let parsed = cert.tbs_certificate.extensions()[k as usize].parsed_extension();
        let ParsedExtension::SubjectKeyIdentifier(expected) = parsed else {
            panic!("certificate {n}: x509-parser has another extension at {k}")
        };

        // 1.10.1[k].3.3
        let path = FieldPath::new(vec![
            PathStep::field(1),
            PathStep::field(10),
            PathStep::index(1, k as usize),
            PathStep::field(3),
            PathStep::field(3),
        ]);
        let arc = ProtoArc::from_node(Arc::new(node));
        // This hashes the whole tree and keeps the digests, so `prove` does not hash it again.
        let start = Instant::now();
        let root = arc.root_hash(&Sha256Alg::new()).expect("root");
        let hashed = start.elapsed();
        let start = Instant::now();
        let mut proof = arc.prove(&path).expect("proof");
        let proved = start.elapsed();
        let start = Instant::now();
        let verified = verify_proof(root, &proof, RedactionMode::None);
        let checked = start.elapsed();
        assert!(verified, "certificate {n}");
        if measured {
            sizes.push(field_proof_size(&proof).expect("a known form"));
            hashing.push(hashed.as_secs_f64() * 1e6);
            proving.push(proved.as_secs_f64() * 1e6);
            verifying.push(checked.as_secs_f64() * 1e6);
        }

        assert_eq!(proof.path, path);
        // The proof also carries the id that makes this the subject key identifier.
        let id = proof.steps[3].sibling_fields.get(&1);
        assert_eq!(id, Some(&ProofValue::BytesInline(KEY_ID.to_vec())));
        let mut other_id = proof.clone();
        let changed = ProofValue::BytesInline(vec![0x55, 0x1d, 0x0f]);
        other_id.steps[3].sibling_fields.insert(1, changed);
        assert!(!verify_proof(root, &other_id, RedactionMode::None), "{n}");
        let ProofValue::BytesInline(proven) = &mut proof.value else {
            panic!("certificate {n}: {:?} is not bytes", proof.value)
        };
        assert_eq!(proven, expected.0, "certificate {n}");
        proven[0] ^= 1;
        assert!(!verify_proof(root, &proof, RedactionMode::None), "{n}");
    }
    let expected_count = if common::is_internal_roots_corpus() {
        121
    } else {
        36
    };
    assert_eq!(sizes.len(), expected_count);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!("121 proofs, {profile} build; minimum, median, maximum:");
    println!("size {:?} bytes", spread(sizes));
    println!("hash the tree {:.1?} us", spread(hashing));
    println!("prove {:.1?} us", spread(proving));
    println!("verify {:.1?} us", spread(verifying));
}
