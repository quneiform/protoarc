// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates protoarc's own protos (`proto/protoarc/*.proto` at the repository root) with
//! buffa-build.

use std::path::PathBuf;
use std::process::Command;

const PROTO_FILES: &[&str] = &[
    "protoarc/path.proto",
    "protoarc/mask_algebra.proto",
    "protoarc/derived_index.proto",
    "protoarc/proof.proto",
];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    // Prefer the crate-local proto directory when packaged for crates.io, falling back to
    // the repository root `proto/` directory in workspace checkouts.
    let local_proto = manifest_dir.join("proto");
    let proto_dir = if local_proto.join(PROTO_FILES[0]).exists() {
        local_proto
    } else {
        manifest_dir.join("../../proto")
    };

    println!("cargo:rerun-if-changed=build.rs");
    for rel in PROTO_FILES {
        println!("cargo:rerun-if-changed={}", proto_dir.join(rel).display());
    }

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include dir");
    let fds_path = out_dir.join("protoarc.fds");

    let output = Command::new(&protoc)
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg(format!("--proto_path={}", vendored_inc.display()))
        .args(PROTO_FILES)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for protoarc-wire:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `google.protobuf.FieldDescriptorProto.Type` is the closed proto2 enum buf.validate uses;
    // buffa-descriptor already generates it, so the import maps there instead of generating a
    // second copy of descriptor.proto.
    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(PROTO_FILES)
        .includes(&[proto_dir.as_path(), vendored_inc.as_path()])
        .include_file("mod.rs")
        .generate_views(false)
        .preserve_unknown_fields(true)
        .extern_path(
            ".google.protobuf.FieldDescriptorProto",
            "::buffa_descriptor::generated::descriptor::FieldDescriptorProto",
        )
        .compile()
        .expect("buffa-build codegen failed for protoarc-wire");
}
