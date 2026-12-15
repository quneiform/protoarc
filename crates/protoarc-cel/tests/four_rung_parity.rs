//! Parity test exercising one validation rule across the Generic (CEL), Dynamic
//! (descriptor reflection + named refusal paths), Typed (wire-bytes decode), and
//! Host-Projected (`project_root_for_paths` + `ProjectedBundle`) rungs.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
};
use buffa_descriptor::{DescriptorPool, DynamicMessage, ReflectMessage, ValueRef};
use cel_core::{CelType, Value as CelValue};
use protoarc_cel::{CelProgram, ProtoArcMessageValue};
use protoarc_tree::{
    FieldValue, MemStore, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg,
};
use protoarc_wire::{
    CanonicalFieldPath, ExactScheme, ProjectedBundle, ProtoArcWireExt, format_named_field_path,
    parse_named_field_path, project_root_for_paths,
};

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

fn policy_pool() -> Arc<DescriptorPool> {
    let slot_msg = DescriptorProto {
        name: Some("Slot".into()),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            fdp("weight", 2, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None),
        ],
        ..Default::default()
    };

    let policy_msg = DescriptorProto {
        name: Some("OwnerPolicy".into()),
        field: vec![
            fdp(
                "threshold",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_UINT64,
                None,
            ),
            fdp(
                "slots",
                2,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Slot"),
            ),
            fdp(
                "audit_memo",
                3,
                Label::LABEL_OPTIONAL,
                Type::TYPE_STRING,
                None,
            ),
        ],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("acme/policy.proto".into()),
        package: Some("acme".into()),
        syntax: Some("proto3".into()),
        message_type: vec![slot_msg, policy_msg],
        ..Default::default()
    };

    Arc::new(
        DescriptorPool::new(FileDescriptorSet {
            file: vec![file],
            ..Default::default()
        })
        .expect("build policy pool"),
    )
}

fn build_policy_arc(threshold: u64, slots: &[(&str, u64)]) -> ProtoArc {
    let slot_vals: Vec<FieldValue> = slots
        .iter()
        .map(|(k, w)| {
            let mut m = BTreeMap::new();
            if !k.is_empty() {
                m.insert(1, FieldValue::String(Arc::from(*k)));
            }
            if *w != 0 {
                m.insert(2, FieldValue::Scalar(Scalar::Uint64(*w)));
            }
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::PlainHash,
                m,
                Vec::new(),
            ))))
        })
        .collect();

    let mut root = BTreeMap::new();
    if threshold != 0 {
        root.insert(1, FieldValue::Scalar(Scalar::Uint64(threshold)));
    }
    if !slot_vals.is_empty() {
        root.insert(2, FieldValue::Repeated(Arc::from(slot_vals)));
    }
    root.insert(3, FieldValue::String(Arc::from("ungranted-audit-memo")));
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        root,
        Vec::new(),
    )))
}

#[derive(Debug, PartialEq, Eq)]
enum CheckOutcome {
    Accept,
    Refuse(CanonicalFieldPath),
}

/// Rung 2 (Dynamic): evaluate over `DynamicMessage` decoded from wire bytes and build refusal
/// paths using `parse_named_field_path`.
fn eval_dynamic(
    pool: &Arc<DescriptorPool>,
    msg_idx: buffa_descriptor::MessageIndex,
    wire: &[u8],
) -> CheckOutcome {
    let desc = pool.message(msg_idx);
    let dyn_msg = DynamicMessage::decode(Arc::clone(pool), msg_idx, wire).expect("decode dynamic");
    let threshold = match dyn_msg.get(desc.field(1).unwrap()) {
        ValueRef::U64(v) => v,
        _ => 0,
    };
    if threshold == 0 {
        return CheckOutcome::Refuse(parse_named_field_path(pool, desc, "threshold").unwrap());
    }
    let slots_fd = desc.field(2).unwrap();
    let mut total_weight = 0u64;
    if let ValueRef::List(slots) = dyn_msg.get(slots_fd) {
        for idx in 0..slots.len() {
            let Some(ValueRef::Message(slot_msg)) = slots.get(idx) else {
                continue;
            };
            let slot_desc = slot_msg.message_descriptor();
            let key = match slot_msg.get(slot_desc.field(1).unwrap()) {
                ValueRef::String(s) => s,
                _ => "",
            };
            if key.is_empty() {
                let named = format!("slots[{idx}].key");
                return CheckOutcome::Refuse(parse_named_field_path(pool, desc, &named).unwrap());
            }
            let weight = match slot_msg.get(slot_desc.field(2).unwrap()) {
                ValueRef::U64(v) => v,
                _ => 0,
            };
            total_weight += weight;
        }
    }
    if total_weight < threshold {
        return CheckOutcome::Refuse(parse_named_field_path(pool, desc, "threshold").unwrap());
    }
    CheckOutcome::Accept
}

/// Rung 3/4 (Projected `ProtoNode`): evaluate directly on the host-projected `ProtoArc`
/// (with `audit_memo` redacted to a canonical PlainHash stub) and produce numbered paths.
fn eval_projected(
    pool: &DescriptorPool,
    desc: &buffa_descriptor::MessageDescriptor,
    projected: &ProtoArc,
) -> CheckOutcome {
    let root = projected.root();
    let threshold = match root.fields().get(&1) {
        Some(FieldValue::Scalar(Scalar::Uint64(v))) => *v,
        _ => 0,
    };
    if threshold == 0 {
        return CheckOutcome::Refuse(parse_named_field_path(pool, desc, "threshold").unwrap());
    }
    let mut total_weight = 0u64;
    if let Some(FieldValue::Repeated(slots)) = root.fields().get(&2) {
        for (idx, item) in slots.iter().enumerate() {
            let FieldValue::Message(NodeRef::Hot(slot)) = item else {
                continue;
            };
            let key = match slot.fields().get(&1) {
                Some(FieldValue::String(s)) => s.as_ref(),
                _ => "",
            };
            if key.is_empty() {
                let named = format!("slots[{idx}].key");
                return CheckOutcome::Refuse(parse_named_field_path(pool, desc, &named).unwrap());
            }
            if let Some(FieldValue::Scalar(Scalar::Uint64(w))) = slot.fields().get(&2) {
                total_weight += *w;
            }
        }
    }
    if total_weight < threshold {
        return CheckOutcome::Refuse(parse_named_field_path(pool, desc, "threshold").unwrap());
    }
    CheckOutcome::Accept
}

#[test]
fn generic_dynamic_and_projected_rungs_agree_on_roots_decisions_and_refusal_paths() {
    let pool = policy_pool();
    let msg_idx = pool.message_index("acme.OwnerPolicy").unwrap();
    let desc = pool.message(msg_idx);
    let alg = Sha256Alg::default();

    // Rung 1 (Generic): CEL program checking threshold > 0 and all slot keys non-empty.
    let cel_prog = CelProgram::compile_source(
        "p.threshold > 0u && p.slots.all(s, size(s.key) > 0)",
        &[("p", CelType::message("acme.OwnerPolicy"))],
        &pool,
    )
    .expect("compile generic CEL rule");

    struct Case<'a> {
        label: &'a str,
        threshold: u64,
        slots: &'a [(&'a str, u64)],
        expected_refusal: Option<&'a str>,
    }

    let cases = [
        Case {
            label: "valid",
            threshold: 2,
            slots: &[("alice", 1), ("bob", 2)],
            expected_refusal: None,
        },
        Case {
            label: "zero_threshold",
            threshold: 0,
            slots: &[("alice", 2)],
            expected_refusal: Some("threshold"),
        },
        Case {
            label: "empty_slot_key",
            threshold: 1,
            slots: &[("alice", 1), ("", 1)],
            expected_refusal: Some("slots[1].key"),
        },
    ];

    for Case {
        label,
        threshold,
        slots,
        expected_refusal,
    } in cases
    {
        let full = build_policy_arc(threshold, slots);
        let full_root = full.root_hash(&alg).unwrap();

        // Rung 1 (Generic CEL) over ProtoArcMessageValue.
        let cel_val = ProtoArcMessageValue::new(full.clone(), Arc::clone(&pool), msg_idx);
        let cel_ok = matches!(
            cel_prog
                .eval(&[("p", CelValue::Message(Box::new(cel_val)))])
                .unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            cel_ok,
            expected_refusal.is_none(),
            "CEL mismatch on {label}"
        );

        // Rung 2 (Dynamic) over plain protobuf wire bytes.
        let wire = full.to_wire_with_scheme(&ExactScheme, &pool, desc).unwrap();
        let dyn_outcome = eval_dynamic(&pool, msg_idx, &wire);

        // Rung 3/4 (Host-projected cold root -> ProjectedBundle -> guest hydrate).
        let store = MemStore::new();
        let cold_root = full.dehydrate(&store).unwrap();
        assert_eq!(cold_root, full_root);
        let read_mask = &["threshold", "slots"];
        let selection = project_root_for_paths(
            &pool,
            desc,
            cold_root,
            &store,
            RedactionMode::PlainHash,
            read_mask,
        )
        .unwrap();
        let bundle = ProjectedBundle::from_selection(&selection).unwrap();
        let guest_arc = bundle.hydrate_for_paths(&pool, desc, read_mask).unwrap();
        assert_eq!(
            guest_arc.root_hash(&alg).unwrap(),
            full_root,
            "projected guest root must equal full root on {label}"
        );

        let proj_outcome = eval_projected(&pool, desc, &guest_arc);
        assert_eq!(
            dyn_outcome, proj_outcome,
            "Dynamic and Projected rungs must agree on {label}"
        );

        match (expected_refusal, &dyn_outcome) {
            (None, CheckOutcome::Accept) => {}
            (Some(exp), CheckOutcome::Refuse(path)) => {
                assert_eq!(
                    format_named_field_path(&pool, desc, path).unwrap(),
                    exp,
                    "refusal path mismatch on {label}"
                );
            }
            other => panic!("unexpected outcome for {label}: {other:?}"),
        }
    }
}
