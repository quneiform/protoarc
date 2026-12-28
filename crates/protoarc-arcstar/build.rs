// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates `arcstar.proto` and `arcstar_lowering.proto` of `proto/protoarc` (at the repository
//! root) with buffa-build, as `protoarc-wire/build.rs` does for `protoarc/path.proto`.
//!
//! It also writes `sample.fds`, the descriptor set of `tests/proto/sample.proto` with its
//! imports, for the integration tests. No code is generated from it, so the sample stays out
//! of the library.

use std::path::{Path, PathBuf};
use std::process::Command;

const PROTO_FILES: &[&str] = &[
    "protoarc/arcstar.proto",
    "protoarc/arcstar_lowering.proto",
    "protoarc/arcstar_dissect.proto",
    "protoarc/arc.proto",
];
const ROOT_POOL_PROTO_FILES: &[&str] = &[
    "protoarc/arcstar.proto",
    "protoarc/arcstar_lowering.proto",
    "protoarc/arcstar_dissect.proto",
    "protoarc/arc.proto",
    "protoarc/path.proto",
    "protoarc/mask_algebra.proto",
    "protoarc/derived_index.proto",
];
const TEST_PROTO_FILES: &[&str] = &["sample.proto"];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let local_proto = manifest_dir.join("proto");
    let proto_dir = if local_proto.join(PROTO_FILES[0]).exists() {
        local_proto
    } else {
        manifest_dir.join("../../proto")
    };
    let test_proto_dir = manifest_dir.join("tests/proto");

    println!("cargo:rerun-if-changed=build.rs");
    for rel in ROOT_POOL_PROTO_FILES {
        println!("cargo:rerun-if-changed={}", proto_dir.join(rel).display());
    }
    for rel in TEST_PROTO_FILES {
        println!(
            "cargo:rerun-if-changed={}",
            test_proto_dir.join(rel).display()
        );
    }

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include dir");

    // `arcstar.fds` includes `protoarc/path.proto` (`sieve = 50401`) and
    // `protoarc/mask_algebra.proto` (`algebra = 50402`) so `schema_root` accepts schemas that
    // combine ProtoArc options with ArcStar options without altering roots of schemas that omit
    // those options.
    let fds_path = out_dir.join("arcstar.fds");
    descriptor_set(
        &protoc,
        &fds_path,
        &[proto_dir.as_path(), vendored_inc.as_path()],
        ROOT_POOL_PROTO_FILES,
    );
    descriptor_set(
        &protoc,
        &out_dir.join("sample.fds"),
        &[
            test_proto_dir.as_path(),
            proto_dir.as_path(),
            vendored_inc.as_path(),
        ],
        TEST_PROTO_FILES,
    );

    // The extendees `google.protobuf.FieldOptions` and `MessageOptions` are buffa-descriptor's
    // generated types, so the import maps there instead of generating a second copy of
    // descriptor.proto.
    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(PROTO_FILES)
        .includes(&[proto_dir.as_path(), vendored_inc.as_path()])
        .include_file("mod.rs")
        .generate_views(false)
        .preserve_unknown_fields(true)
        .extern_path(
            ".google.protobuf",
            "::buffa_descriptor::generated::descriptor",
        )
        .compile()
        .expect("buffa-build codegen failed for protoarc-arcstar");
}

fn descriptor_set(protoc: &Path, out: &Path, includes: &[&Path], files: &[&str]) {
    let mut cmd = Command::new(protoc);
    cmd.arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", out.display()));
    for inc in includes {
        cmd.arg(format!("--proto_path={}", inc.display()));
    }
    let output = cmd
        .args(files)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for protoarc-arcstar ({}):\n{}",
        files.join(", "),
        String::from_utf8_lossy(&output.stderr)
    );
}
