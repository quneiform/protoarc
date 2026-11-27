use std::path::PathBuf;
use std::process::Command;

const PROTO_FILES: &[&str] = &[
    "cel/expr/syntax.proto",
    "cel/expr/checked.proto",
    "cel/expr/value.proto",
];

const EXTRA_DESCRIPTOR_FILES: &[&str] = &["google/protobuf/wrappers.proto"];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let proto_dir = manifest_dir.join("proto");

    println!("cargo:rerun-if-changed=build.rs");
    for rel in PROTO_FILES {
        println!("cargo:rerun-if-changed={}", proto_dir.join(rel).display());
    }

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include dir");
    let fds_path = out_dir.join("cel_expr.fds");

    let output = Command::new(&protoc)
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg(format!("--proto_path={}", vendored_inc.display()))
        .args(PROTO_FILES)
        .args(EXTRA_DESCRIPTOR_FILES)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for protoarc-cel:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(PROTO_FILES)
        .includes(&[proto_dir.as_path(), vendored_inc.as_path()])
        .include_file("mod.rs")
        .generate_views(true)
        .preserve_unknown_fields(true)
        .use_bytes_type()
        .map_type_in(
            buffa_build::MapRepr::BTreeMap,
            &[".cel.expr.CheckedExpr", ".cel.expr.SourceInfo"],
        )
        .compile()
        .expect("buffa-build codegen failed for protoarc-cel");
}
