// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Writes `der-tests.fds`, the descriptor set of `tests/proto/*.proto` with their imports,
//! for the integration tests. The library itself has no generated code.

use std::path::PathBuf;
use std::process::Command;

const TEST_PROTO_FILES: &[&str] = &["x509.proto", "rules.proto", "proto2.proto", "edition.proto"];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let local_proto = manifest_dir.join("proto");
    let proto_dir = if local_proto.join("protoarc/arcstar.proto").exists() {
        local_proto
    } else {
        manifest_dir.join("../../proto")
    };
    let test_proto_dir = manifest_dir.join("tests/proto");

    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rerun-if-changed={}",
        proto_dir.join("protoarc/arcstar.proto").display()
    );
    for rel in TEST_PROTO_FILES {
        println!(
            "cargo:rerun-if-changed={}",
            test_proto_dir.join(rel).display()
        );
    }

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include dir");
    let mut cmd = Command::new(protoc);
    cmd.arg("--include_imports").arg(format!(
        "--descriptor_set_out={}",
        out_dir.join("der-tests.fds").display()
    ));
    for inc in [&test_proto_dir, &proto_dir, &vendored_inc] {
        cmd.arg(format!("--proto_path={}", inc.display()));
    }
    let output = cmd
        .args(TEST_PROTO_FILES)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for protoarc-der ({}):\n{}",
        TEST_PROTO_FILES.join(", "),
        String::from_utf8_lossy(&output.stderr)
    );
}
