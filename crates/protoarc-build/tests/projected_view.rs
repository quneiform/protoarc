use std::collections::BTreeMap;
use std::process::Command;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet,
};
use protoarc_build::{Config, ProjectedRedactionMode, ProjectedViewSpec};

fn fdp(
    name: &str,
    number: i32,
    label: Label,
    ty: Type,
    type_name: Option<&str>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ty),
        type_name: type_name.map(Into::into),
        ..Default::default()
    }
}

fn order_fds() -> FileDescriptorSet {
    let status_enum = EnumDescriptorProto {
        name: Some("OrderStatus".into()),
        value: vec![
            EnumValueDescriptorProto {
                name: Some("PENDING".into()),
                number: Some(0),
                ..Default::default()
            },
            EnumValueDescriptorProto {
                name: Some("APPROVED".into()),
                number: Some(1),
                ..Default::default()
            },
            EnumValueDescriptorProto {
                name: Some("REJECTED".into()),
                number: Some(2),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let address_msg = DescriptorProto {
        name: Some("Address".into()),
        field: vec![
            fdp("city", 1, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            fdp("zip", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let order_msg = DescriptorProto {
        name: Some("Order".into()),
        field: vec![
            fdp("id", 1, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            fdp("count", 2, Label::LABEL_OPTIONAL, Type::TYPE_INT64, None),
            fdp(
                "secret_note",
                3,
                Label::LABEL_OPTIONAL,
                Type::TYPE_STRING,
                None,
            ),
            fdp(
                "shipping",
                4,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.Address"),
            ),
            fdp(
                "status",
                5,
                Label::LABEL_OPTIONAL,
                Type::TYPE_ENUM,
                Some(".acme.OrderStatus"),
            ),
        ],
        ..Default::default()
    };

    // proto2 syntax so `OrderStatus` is a closed enum and scalar fields have explicit presence.
    let file = FileDescriptorProto {
        name: Some("acme/order.proto".into()),
        package: Some("acme".into()),
        syntax: Some("proto2".into()),
        enum_type: vec![status_enum],
        message_type: vec![address_msg, order_msg],
        ..Default::default()
    };

    FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    }
}

#[test]
fn generates_typed_non_stub_struct_with_private_siblings_and_closed_enum_guard() {
    let fds = order_fds();
    let mut cfg = Config::new();
    cfg.descriptor_set_bytes(fds.encode_to_vec())
        .projected_view(ProjectedViewSpec::new(
            "OrderPolicyView",
            "acme.Order",
            &["id", "count", "shipping.city", "status"],
        ));

    let code = cfg.generate_projected_views_to_string().unwrap();

    // Materialized fields are public concrete Rust types (non-stub by construction).
    assert!(code.contains("pub id: ::core::option::Option<::alloc::string::String>,"));
    assert!(code.contains("pub count: ::core::option::Option<i64>,"));
    assert!(code.contains("pub shipping: ::core::option::Option<OrderPolicyViewShipping>,"));
    assert!(code.contains("pub status: ::core::option::Option<i32>,"));
    assert!(code.contains("pub city: ::core::option::Option<::alloc::string::String>,"));

    // Untouched siblings are private OpaqueSibling slots (no `pub` visibility).
    assert!(code.contains("    __sib_3_secret_note: ::core::option::Option<OpaqueSibling>,"));
    assert!(!code.contains("pub secret_note"));
    assert!(code.contains("    __sib_2_zip: ::core::option::Option<OpaqueSibling>,"));
    assert!(!code.contains("pub zip"));

    // Closed enum discriminant validation emitted for proto2 `OrderStatus`.
    assert!(code.contains("::core::matches!(*__v, 0i32 | 1i32 | 2i32)"));
}

#[test]
fn rejects_unknown_materialized_path() {
    let fds = order_fds();
    let mut cfg = Config::new();
    cfg.descriptor_set_bytes(fds.encode_to_vec())
        .projected_view(ProjectedViewSpec::new(
            "BadView",
            "acme.Order",
            &["does_not_exist"],
        ));

    let err = cfg.generate_projected_views_to_string().unwrap_err();
    assert!(
        err.to_string().contains("does not exist"),
        "unexpected error: {err}"
    );
}

#[test]
fn compiled_projected_view_matches_protoarc_root_before_and_after_mutation_and_rejects_adversarial_stubs()
{
    let fds = order_fds();
    let fds_bytes = fds.encode_to_vec();

    // 1. Generate pure `#![no_std]` view (no protoarc-tree dependency).
    let mut no_std_cfg = Config::new();
    no_std_cfg
        .descriptor_set_bytes(fds_bytes.clone())
        .projected_view(
            ProjectedViewSpec::new(
                "OrderNoStdView",
                "acme.Order",
                &["id", "count", "shipping.city", "status"],
            )
            .redaction_mode(ProjectedRedactionMode::PlainHash)
            .emit_tree_hydrator(false),
        );
    let no_std_code = no_std_cfg.generate_projected_views_to_string().unwrap();

    // 2. Generate full hydrator view for end-to-end Merkle parity & adversarial tests.
    let mut e2e_cfg = Config::new();
    e2e_cfg
        .descriptor_set_bytes(fds_bytes)
        .projected_view(ProjectedViewSpec::new(
            "OrderPolicyView",
            "acme.Order",
            &["id", "count", "shipping.city", "status"],
        ));
    let e2e_code = e2e_cfg.generate_projected_views_to_string().unwrap();

    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let rule_path = workspace_root.join("crates/protoarc-rule");
    let tree_path = workspace_root.join("crates/protoarc-tree");

    let tmp = std::env::temp_dir().join(format!(
        "protoarc_projected_view_e2e_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src")).unwrap();

    let cargo_toml = format!(
        r#"[package]
name = "projected-view-e2e"
version = "0.1.0"
edition = "2024"

[dependencies]
protoarc-rule = {{ path = "{}", default-features = false, features = ["alloc"] }}

[dev-dependencies]
protoarc-tree = {{ path = "{}" }}
"#,
        rule_path.display(),
        tree_path.display(),
    );
    std::fs::write(tmp.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(tmp.join("src/no_std_view.rs"), no_std_code).unwrap();
    std::fs::write(tmp.join("src/e2e_view.rs"), e2e_code).unwrap();

    let lib_rs = r#"#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod no_std_view;
#[cfg(test)]
pub mod e2e_view;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use protoarc_rule::{FieldKindTag, RedactionMode, Scalar, TreeHash};
    use protoarc_tree::{
        FieldKind, FieldKindTable, FieldPath, FieldValue, Mask, NodeRef, PathStep, ProtoArc,
        ProtoNode, ScalarKind, Stub, ValueKind, provisional_chunk_config,
    };

    use crate::e2e_view::{OrderPolicyView, ProjectionError};

    fn order_kinds() -> FieldKindTable {
        let mut t = FieldKindTable::new();
        let root = t.root();
        let addr = t.message();
        t.field(addr, 1, FieldKind::Singular(ValueKind::String)).unwrap();
        t.field(addr, 2, FieldKind::Singular(ValueKind::String)).unwrap();

        t.field(root, 1, FieldKind::Singular(ValueKind::String)).unwrap();
        t.field(root, 2, FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int64))).unwrap();
        t.field(root, 3, FieldKind::Singular(ValueKind::String)).unwrap();
        t.field(root, 4, FieldKind::Singular(ValueKind::Message(addr))).unwrap();
        t.field(root, 5, FieldKind::Singular(ValueKind::Scalar(ScalarKind::Enum))).unwrap();
        t
    }

    fn build_full_order(count: i64, city: &str) -> ProtoArc {
        let mut addr = BTreeMap::new();
        addr.insert(1, FieldValue::String(Arc::from(city)));
        addr.insert(2, FieldValue::String(Arc::from("10001")));
        let addr_node = Arc::new(ProtoNode::new(RedactionMode::PlainHash, addr, Vec::new()));

        let mut order = BTreeMap::new();
        order.insert(1, FieldValue::String(Arc::from("ord-1")));
        order.insert(2, FieldValue::Scalar(Scalar::Int64(count)));
        order.insert(3, FieldValue::String(Arc::from("top-secret-memo")));
        order.insert(4, FieldValue::Message(NodeRef::Hot(addr_node)));
        order.insert(5, FieldValue::Scalar(Scalar::Enum(1)));
        ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            order,
            Vec::new(),
        )))
    }

    #[test]
    fn sparse_witness_hydration_mutation_and_root_after_parity() {
        let cfg = provisional_chunk_config();
        let kinds = order_kinds();
        let full_before = build_full_order(42, "NYC");
        let full_after = build_full_order(99, "SF");

        // Mask via real ProtoArc PlainHash disclosure so `secret_note` (#3) and `shipping.zip` (#4.2)
        // become canonical PlainHash Stubs while `id`, `count`, `shipping.city`, `status` stay hot.
        let mask = Mask::selecting(vec![
            FieldPath::new(vec![PathStep::field(1)]),
            FieldPath::new(vec![PathStep::field(2)]),
            FieldPath::new(vec![PathStep::field(4), PathStep::field(1)]),
            FieldPath::new(vec![PathStep::field(5)]),
        ]);
        let masked_arc = full_before.apply(&mask, &kinds).unwrap().into_arc();

        // Hydrate into typed non-stub view.
        let mut view = OrderPolicyView::from_proto_node(masked_arc.root()).unwrap();
        assert_eq!(view.id.as_deref(), Some("ord-1"));
        assert_eq!(view.count, Some(42));
        assert_eq!(view.status, Some(1));
        assert_eq!(
            view.shipping.as_ref().and_then(|s| s.city.as_deref()),
            Some("NYC")
        );

        // `root_before` computed directly via `protoarc-rule` matches both full and masked ProtoArc.
        let root_before = view.try_tree_hash(&cfg).unwrap();
        assert_eq!(root_before, masked_arc.try_tree_hash().unwrap());
        assert_eq!(root_before, full_before.try_tree_hash().unwrap());

        // Mutate typed fields directly in guest logic (carrying opaque siblings untouched).
        view.count = Some(99);
        view.shipping.as_mut().unwrap().city = Some("SF".to_owned());

        // `root_after` matches mutating the full unredacted ProtoArc bit-for-bit!
        let root_after = view.try_tree_hash(&cfg).unwrap();
        assert_eq!(root_after, full_after.try_tree_hash().unwrap());
        assert_ne!(root_before, root_after);
    }

    #[test]
    fn rejects_stub_in_materialized_field_invalid_closed_enum_and_unmasked_sibling() {
        // 1. Adversarial Stub in materialized field `count` (#2).
        let mut bad_stub = BTreeMap::new();
        bad_stub.insert(
            2,
            FieldValue::Stub(Stub::value(FieldKindTag::Int64, TreeHash::sha256([7u8; 32]))),
        );
        let node = ProtoNode::new(RedactionMode::PlainHash, bad_stub, Vec::new());
        assert_eq!(
            OrderPolicyView::from_proto_node(&node),
            Err(ProjectionError::UnexpectedStub {
                message: ".acme.Order",
                field: "count",
                field_number: 2,
            })
        );

        // 2. Out-of-range closed enum discriminant `99` in `status` (#5).
        let mut bad_enum = BTreeMap::new();
        bad_enum.insert(5, FieldValue::Scalar(Scalar::Enum(99)));
        let node = ProtoNode::new(RedactionMode::PlainHash, bad_enum, Vec::new());
        assert_eq!(
            OrderPolicyView::from_proto_node(&node),
            Err(ProjectionError::InvalidClosedEnum {
                message: ".acme.Order",
                field: "status",
                value: 99,
            })
        );

        // 3. Unmasked hot sibling in `secret_note` (#3) violates minimal-witness discipline.
        let mut unmasked = BTreeMap::new();
        unmasked.insert(3, FieldValue::String(Arc::from("leaked")));
        let node = ProtoNode::new(RedactionMode::PlainHash, unmasked, Vec::new());
        assert_eq!(
            OrderPolicyView::from_proto_node(&node),
            Err(ProjectionError::UnmaskedSibling {
                message: ".acme.Order",
                field: "secret_note",
                field_number: 3,
            })
        );
    }

    #[test]
    fn seeded_200_sparse_witness_battery_and_adversarial_fault_injection() {
        let cfg = provisional_chunk_config();
        let kinds = order_kinds();
        let mask = Mask::selecting(vec![
            FieldPath::new(vec![PathStep::field(1)]),
            FieldPath::new(vec![PathStep::field(2)]),
            FieldPath::new(vec![PathStep::field(4), PathStep::field(1)]),
            FieldPath::new(vec![PathStep::field(5)]),
        ]);

        for seed in 0u64..200 {
            let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
            let mut next = || -> u64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };

            let count_before = (next() as i64) % 100_000;
            let count_after = (next() as i64) % 100_000;
            let status_before = (next() % 3) as i32;
            let status_after = (next() % 3) as i32;
            let city_before = format!("city-{}", next() % 1000);
            let city_after = format!("city-{}", next() % 1000);
            let zip = format!("{:05}", next() % 100_000);
            let secret = format!("secret-payload-{}", next());

            let build_tree = |count: i64, status: i32, city: &str| {
                let mut addr = BTreeMap::new();
                addr.insert(1, FieldValue::String(Arc::from(city)));
                if seed % 4 != 0 {
                    addr.insert(2, FieldValue::String(Arc::from(zip.as_str())));
                }
                let addr_node = Arc::new(ProtoNode::new(RedactionMode::PlainHash, addr, Vec::new()));

                let mut order = BTreeMap::new();
                order.insert(1, FieldValue::String(Arc::from(format!("ord-{seed}"))));
                order.insert(2, FieldValue::Scalar(Scalar::Int64(count)));
                if seed % 3 != 0 {
                    order.insert(3, FieldValue::String(Arc::from(secret.as_str())));
                }
                order.insert(4, FieldValue::Message(NodeRef::Hot(addr_node)));
                order.insert(5, FieldValue::Scalar(Scalar::Enum(status)));
                ProtoArc::from_node(Arc::new(ProtoNode::new(
                    RedactionMode::PlainHash,
                    order,
                    Vec::new(),
                )))
            };

            let full_before = build_tree(count_before, status_before, &city_before);
            let full_after = build_tree(count_after, status_after, &city_after);
            let masked = full_before.apply(&mask, &kinds).unwrap().into_arc();

            let mut view = OrderPolicyView::from_proto_node(masked.root()).unwrap();
            assert_eq!(
                view.try_tree_hash(&cfg).unwrap(),
                full_before.try_tree_hash().unwrap(),
                "seed {seed}: root_before mismatch"
            );

            view.count = Some(count_after);
            view.status = Some(status_after);
            view.shipping.as_mut().unwrap().city = Some(city_after.clone());

            assert_eq!(
                view.try_tree_hash(&cfg).unwrap(),
                full_after.try_tree_hash().unwrap(),
                "seed {seed}: root_after mismatch"
            );

            // Adversarial fault injection on every seed:
            // (a) stub in materialized field `count`
            let mut f_stub = masked.root().fields().clone();
            f_stub.insert(
                2,
                FieldValue::Stub(Stub::value(
                    FieldKindTag::Int64,
                    TreeHash::sha256([seed as u8; 32]),
                )),
            );
            assert!(matches!(
                OrderPolicyView::from_proto_node(&ProtoNode::new(
                    RedactionMode::PlainHash,
                    f_stub,
                    Vec::new()
                )),
                Err(ProjectionError::UnexpectedStub { field: "count", .. })
            ));

            // (b) out-of-range closed enum discriminant
            let mut f_enum = masked.root().fields().clone();
            let bad_val = 3 + (seed % 50) as i32;
            f_enum.insert(5, FieldValue::Scalar(Scalar::Enum(bad_val)));
            assert!(matches!(
                OrderPolicyView::from_proto_node(&ProtoNode::new(
                    RedactionMode::PlainHash,
                    f_enum,
                    Vec::new()
                )),
                Err(ProjectionError::InvalidClosedEnum { field: "status", .. })
            ));
        }
    }
}
"#;
    std::fs::write(tmp.join("src/lib.rs"), lib_rs).unwrap();

    // Share the workspace target dir so protoarc-rule / protoarc-tree are already built.
    let target_dir = workspace_root.join("target");
    let status = Command::new(env!("CARGO"))
        .arg("test")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(tmp.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .status()
        .expect("failed to run cargo test on generated projected view crate");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        status.success(),
        "generated projected view e2e crate failed tests"
    );
}

// Keep unused BTreeMap import from warning if removed later.
#[allow(dead_code)]
fn _unused_map() -> BTreeMap<u32, u32> {
    BTreeMap::new()
}
