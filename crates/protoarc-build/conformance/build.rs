//! Generates the projected views of `fixture/order.rs` with protoarc-build, so the crate
//! compiles them the way a consumer's build does:
//! - `no_std_view.rs`: a PlainHash view with no tree hydrator, compiled by `src/lib.rs` under
//!   `#![no_std]` against protoarc-rule alone;
//! - `e2e_view.rs`: the full view with its protoarc-tree hydrator, compiled by `tests/`.

use std::path::PathBuf;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet,
};
use protoarc_build::{Config, ProjectedRedactionMode, ProjectedViewSpec};

include!("fixture/order.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=fixture/order.rs");
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let fds_bytes = order_fds().encode_to_vec();

    let mut no_std_cfg = Config::new();
    no_std_cfg
        .descriptor_set_bytes(fds_bytes.clone())
        .projected_view(
            ProjectedViewSpec::new("OrderNoStdView", "acme.Order", ORDER_VIEW_PATHS)
                .redaction_mode(ProjectedRedactionMode::PlainHash)
                .emit_tree_hydrator(false),
        );
    let no_std_code = no_std_cfg
        .generate_projected_views_to_string()
        .expect("generate the no_std projected view");
    std::fs::write(out_dir.join("no_std_view.rs"), no_std_code).expect("write no_std_view.rs");

    let mut e2e_cfg = Config::new();
    e2e_cfg
        .descriptor_set_bytes(fds_bytes)
        .projected_view(ProjectedViewSpec::new(
            "OrderPolicyView",
            "acme.Order",
            ORDER_VIEW_PATHS,
        ));
    let e2e_code = e2e_cfg
        .generate_projected_views_to_string()
        .expect("generate the hydrating projected view");
    std::fs::write(out_dir.join("e2e_view.rs"), e2e_code).expect("write e2e_view.rs");
}
