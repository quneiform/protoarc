// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The root of the X.509 schema with its lowering.

mod common;

use std::time::Instant;

use buffa::Message;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use common::{X509, corpus, x509_lowering};
use protoarc_arcstar::{How, RootError, check_lowering_root, lowering_root, schema_root};
use protoarc_der::{DerScheme, from_der};
use protoarc_tree::{RedactionMode, Sha256Alg};

/// `x509.proto` with the files it imports.
fn schema() -> FileDescriptorSet {
    let all = include_bytes!(concat!(env!("OUT_DIR"), "/der-tests.fds"));
    let mut set = FileDescriptorSet::decode_from_slice(all).expect("descriptor set");
    let wanted = [
        "x509.proto",
        "protoarc/arcstar.proto",
        "google/protobuf/descriptor.proto",
    ];
    // Not `arcstar_lowering.proto`: an addition to that file changes no schema.
    let held = set.file.iter().filter_map(|file| file.name.as_deref());
    assert!(held.clone().any(|name| name == "protoarc/arcstar.proto"));
    assert!(!held.clone().any(|name| name.contains("lowering")));
    set.file
        .retain(|file| wanted.contains(&file.name.as_deref().expect("name")));
    assert_eq!(set.file.len(), 3);
    set
}

#[test]
fn x509_has_a_root_and_still_decodes() {
    let alg = Sha256Alg::new();
    let set = schema();
    let mut lowering = x509_lowering();
    lowering.schema = schema_root(&alg, &set).expect("root").as_bytes().to_vec();
    let expected = lowering_root(&alg, &lowering).expect("root");
    assert_eq!(check_lowering_root(&alg, expected, &set, &lowering), Ok(()));

    let mut other = lowering.clone();
    let Some(How::Der(der)) = &mut other.how else {
        panic!("a DER lowering")
    };
    der.fields[0].tag = 1;
    let error = check_lowering_root(&alg, expected, &set, &other).unwrap_err();
    assert!(matches!(error, RootError::OtherLowering { .. }), "{error}");

    let mut other = set.clone();
    let file = other
        .file
        .iter_mut()
        .find(|file| file.name.as_deref() == Some("x509.proto"))
        .expect("x509.proto");
    file.message_type[0].field[0].name = Some("tbs".into());
    let error = check_lowering_root(&alg, expected, &other, &lowering).unwrap_err();
    assert!(matches!(error, RootError::OtherSchema { .. }), "{error}");

    // The scheme takes the lowering with the root and, as before, without it.
    let x509 = X509::new();
    let scheme = DerScheme::new(lowering).expect("the X.509 lowering");
    let cert = &corpus()[0];
    let with = from_der(&scheme, &x509.pool, x509.desc(), cert, RedactionMode::None);
    let without = x509.decode(cert).expect("decodes").node;
    assert_eq!(with.expect("decodes").node.tree_hash(), without.tree_hash());
}

/// Run with `--release -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn time_of_the_x509_root() {
    const RUNS: u32 = 200;
    let alg = Sha256Alg::new();
    let set = schema();
    let mut lowering = x509_lowering();
    let start = Instant::now();
    lowering.schema = schema_root(&alg, &set).expect("root").as_bytes().to_vec();
    println!("schema root, first call: {:?}", start.elapsed());
    let start = Instant::now();
    for _ in 0..RUNS {
        schema_root(&alg, &set).expect("root");
    }
    let bytes = set.encode_to_vec().len();
    println!("schema root: {:?}, {bytes} bytes", start.elapsed() / RUNS);
    let start = Instant::now();
    for _ in 0..RUNS {
        lowering_root(&alg, &lowering).expect("root");
    }
    println!("lowering root: {:?}", start.elapsed() / RUNS);
}
