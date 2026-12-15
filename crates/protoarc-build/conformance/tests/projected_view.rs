//! protoarc-build's projected views over the `acme.Order` fixture: the text the generator
//! emits, and the views `build.rs` generated, compiled and run against protoarc-tree.

extern crate alloc;

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet,
};
use protoarc_build::{Config, ProjectedViewSpec};
use protoarc_rule::{FieldKindTag, RedactionMode, Scalar, TreeHash};
use protoarc_tree::{
    FieldKind, FieldKindTable, FieldPath, FieldValue, Mask, NodeRef, PathStep, ProtoArc, ProtoNode,
    ScalarKind, Stub, ValueKind, provisional_chunk_config,
};

use e2e_view::{OrderPolicyView, ProjectionError};

include!("../fixture/order.rs");

/// The hydrating `acme.Order` view `build.rs` generated. The generator emits the whole view
/// API; these tests call part of it.
#[allow(dead_code)]
mod e2e_view {
    include!(concat!(env!("OUT_DIR"), "/e2e_view.rs"));
}

fn order_kinds() -> FieldKindTable {
    let mut t = FieldKindTable::new();
    let root = t.root();
    let addr = t.message();
    t.field(addr, 1, FieldKind::Singular(ValueKind::String))
        .unwrap();
    t.field(addr, 2, FieldKind::Singular(ValueKind::String))
        .unwrap();

    t.field(root, 1, FieldKind::Singular(ValueKind::String))
        .unwrap();
    t.field(
        root,
        2,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int64)),
    )
    .unwrap();
    t.field(root, 3, FieldKind::Singular(ValueKind::String))
        .unwrap();
    t.field(root, 4, FieldKind::Singular(ValueKind::Message(addr)))
        .unwrap();
    t.field(
        root,
        5,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Enum)),
    )
    .unwrap();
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
        FieldValue::Stub(Stub::value(
            FieldKindTag::Int64,
            TreeHash::sha256([7u8; 32]),
        )),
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
            Err(ProjectionError::InvalidClosedEnum {
                field: "status",
                ..
            })
        ));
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
            ORDER_VIEW_PATHS,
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
    assert!(code.contains("::core::matches!(*__v, 0i32..=2i32)"));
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
