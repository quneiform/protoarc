// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use protoarc_tree::{
    CountingBlockStore, FieldValue, MemStore, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar,
    Sha256Alg,
};
use protoarc_wire::{
    PathError, ProjectedBundle, format_named_field_path, mask_from_named_paths, parse_field_path,
    parse_named_field_path, project_arc_for_paths, project_root_for_paths,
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

fn map_entry(
    name: &str,
    key_ty: Type,
    val_ty: Type,
    val_type_name: Option<&str>,
) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.into()),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, key_ty, None),
            fdp("value", 2, Label::LABEL_OPTIONAL, val_ty, val_type_name),
        ],
        options: buffa::MessageField::some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn vault_pool() -> DescriptorPool {
    let slot_msg = DescriptorProto {
        name: Some("Slot".into()),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            fdp("word", 2, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
        ],
        ..Default::default()
    };

    let owner_msg = DescriptorProto {
        name: Some("Owner".into()),
        field: vec![
            fdp("weight", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None),
            fdp("note", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let meta_msg = DescriptorProto {
        name: Some("Meta".into()),
        field: vec![
            fdp("label", 1, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            fdp(
                "secret_audit",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_STRING,
                None,
            ),
        ],
        ..Default::default()
    };

    let vault_msg = DescriptorProto {
        name: Some("Vault".into()),
        field: vec![
            fdp(
                "threshold",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_UINT64,
                None,
            ),
            fdp(
                "meta",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.Meta"),
            ),
            fdp(
                "slots",
                3,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Slot"),
            ),
            fdp(
                "owners",
                4,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Vault.OwnersEntry"),
            ),
            fdp(
                "by_id",
                5,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Vault.ByIdEntry"),
            ),
            fdp(
                "by_uid",
                6,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Vault.ByUidEntry"),
            ),
            fdp(
                "flags",
                7,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".acme.Vault.FlagsEntry"),
            ),
            fdp(
                "owner_count",
                8,
                Label::LABEL_OPTIONAL,
                Type::TYPE_UINT64,
                None,
            ),
        ],
        nested_type: vec![
            map_entry(
                "OwnersEntry",
                Type::TYPE_STRING,
                Type::TYPE_MESSAGE,
                Some(".acme.Owner"),
            ),
            map_entry("ByIdEntry", Type::TYPE_INT64, Type::TYPE_STRING, None),
            map_entry("ByUidEntry", Type::TYPE_UINT64, Type::TYPE_STRING, None),
            map_entry("FlagsEntry", Type::TYPE_BOOL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("acme/vault.proto".into()),
        package: Some("acme".into()),
        syntax: Some("proto3".into()),
        message_type: vec![slot_msg, owner_msg, meta_msg, vault_msg],
        ..Default::default()
    };

    DescriptorPool::new(FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    })
    .expect("build vault pool")
}

#[test]
fn named_paths_match_numbered_paths_and_roundtrip() {
    let pool = vault_pool();
    let desc = pool.message_by_name("acme.Vault").unwrap();

    let cases = [
        ("", "acme.Vault", ""),
        ("threshold", "acme.Vault#1", "threshold"),
        ("meta.label", "acme.Vault#2#1", "meta.label"),
        ("slots[3].key", "acme.Vault#3[3]#1", "slots[3].key"),
        ("slots[*].word", "acme.Vault#3[*]#2", "slots[*].word"),
        ("slots[1..4].key", "acme.Vault#3[1..4]#1", "slots[1..4].key"),
        (
            "slots[1..=3].key",
            "acme.Vault#3[1..=3]#1",
            "slots[1..=3].key",
        ),
        (
            r#"owners["alice"].weight"#,
            r#"acme.Vault#4["alice"]#1"#,
            r#"owners["alice"].weight"#,
        ),
        (
            r#"owners["a\"b\\c"].note"#,
            r#"acme.Vault#4["a\"b\\c"]#2"#,
            r#"owners["a\"b\\c"].note"#,
        ),
        ("by_id[-7]", "acme.Vault#5[-7]", "by_id[-7]"),
        ("by_uid[42u]", "acme.Vault#6[42u]", "by_uid[42u]"),
        ("by_uid[42]", "acme.Vault#6[42u]", "by_uid[42u]"),
        ("flags[true]", "acme.Vault#7[true]", "flags[true]"),
        // json_name fallback resolves to the same canonical path and formats with proto field name.
        ("ownerCount", "acme.Vault#8", "owner_count"),
    ];

    for (named_in, numbered, canonical_named) in cases {
        let from_named = parse_named_field_path(&pool, desc, named_in)
            .unwrap_or_else(|e| panic!("failed to parse named path {named_in:?}: {e}"));
        let (_, from_numbered) = parse_field_path(&pool, numbered)
            .unwrap_or_else(|e| panic!("failed to parse numbered path {numbered:?}: {e}"));

        assert_eq!(
            from_named, from_numbered,
            "named {named_in:?} must match numbered {numbered:?}"
        );
        if !from_named.steps.is_empty() {
            assert_eq!(
                from_named.to_structural().unwrap(),
                from_numbered.to_structural().unwrap(),
                "structural FieldPath must match for {named_in:?}"
            );
        } else {
            assert!(from_named.to_structural().is_err());
            assert!(from_numbered.to_structural().is_err());
        }

        let formatted = format_named_field_path(&pool, desc, &from_named).unwrap();
        assert_eq!(formatted, canonical_named);
        assert_eq!(
            parse_named_field_path(&pool, desc, &formatted).unwrap(),
            from_named,
            "format_named_field_path must round-trip for {named_in:?}"
        );
    }
}

#[test]
fn named_path_rejects_invalid_inputs() {
    let pool = vault_pool();
    let desc = pool.message_by_name("acme.Vault").unwrap();

    for bad in [
        ".threshold",
        "threshold.",
        "meta..label",
        "no_such_field",
        "meta.no_such_field",
        "threshold[0]",
        "threshold.sub",
        "slots[3",
        "slots[abc].key",
        "owners[1..3].weight",
        "owners[42].weight",
        "flags[maybe]",
        "slots[0]extra",
    ] {
        assert!(
            matches!(
                parse_named_field_path(&pool, desc, bad),
                Err(PathError::InvalidArgument(_))
            ),
            "expected InvalidArgument for {bad:?}"
        );
    }

    let other_desc = pool.message_by_name("acme.Slot").unwrap();
    let vault_path = parse_named_field_path(&pool, desc, "slots[0].key").unwrap();
    assert!(matches!(
        format_named_field_path(&pool, other_desc, &vault_path),
        Err(PathError::InvalidArgument(_))
    ));
}

fn build_vault_arc(mode: RedactionMode) -> ProtoArc {
    let mut meta = BTreeMap::new();
    meta.insert(1, FieldValue::String(Arc::from("primary-safe")));
    meta.insert(2, FieldValue::String(Arc::from("confidential-audit-log")));
    let meta_node = Arc::new(ProtoNode::new(mode, meta, Vec::new()));

    let mut slot0 = BTreeMap::new();
    slot0.insert(1, FieldValue::Bytes(bytes::Bytes::from_static(b"slot-0-k")));
    slot0.insert(2, FieldValue::Bytes(bytes::Bytes::from_static(b"slot-0-w")));
    let slot0_node = Arc::new(ProtoNode::new(mode, slot0, Vec::new()));

    let mut owner_alice = BTreeMap::new();
    owner_alice.insert(1, FieldValue::Scalar(Scalar::Uint64(2)));
    owner_alice.insert(2, FieldValue::String(Arc::from("private-owner-note")));
    let owner_alice_node = Arc::new(ProtoNode::new(mode, owner_alice, Vec::new()));

    let mut owners = BTreeMap::new();
    owners.insert(
        protoarc_tree::MapKey::String("alice".into()),
        FieldValue::Message(NodeRef::Hot(owner_alice_node)),
    );

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::Scalar(Scalar::Uint64(2)));
    root.insert(2, FieldValue::Message(NodeRef::Hot(meta_node)));
    root.insert(
        3,
        FieldValue::Repeated(Arc::from(vec![FieldValue::Message(NodeRef::Hot(
            slot0_node,
        ))])),
    );
    root.insert(4, FieldValue::Map(Arc::new(owners)));
    root.insert(8, FieldValue::Scalar(Scalar::Uint64(3)));

    ProtoArc::from_node(Arc::new(ProtoNode::new(mode, root, Vec::new())))
}

#[test]
fn host_projection_from_cold_root_and_bundle_preserves_root_without_reading_ungranted_siblings() {
    let pool = vault_pool();
    let desc = pool.message_by_name("acme.Vault").unwrap();
    let alg = Sha256Alg::default();

    let full = build_vault_arc(RedactionMode::PlainHash);
    let full_root = full.root_hash(&alg).unwrap();

    // 1. In-memory projection using named paths.
    let select_paths = &["threshold", "meta.label", "owner_count"];
    let in_mem = project_arc_for_paths(&pool, desc, &full, select_paths).unwrap();
    assert_eq!(in_mem.arc().root_hash(&alg).unwrap(), full_root);

    // Verify mask_from_named_paths produces the exact same Mask.
    let mask = mask_from_named_paths(&pool, desc, select_paths, &[]).unwrap();
    assert_eq!(mask.select.len(), 3);
    assert!(mask.drop.is_empty());

    // 2. Dehydrate full tree to a CountingBlockStore and project directly from cold root hash.
    let backing = MemStore::new();
    let stored_root = full.dehydrate(&backing).unwrap();
    assert_eq!(stored_root, full_root);
    let full_block_count = backing.len();

    let counting = CountingBlockStore::new(backing);
    let from_cold = project_root_for_paths(
        &pool,
        desc,
        stored_root,
        &counting,
        RedactionMode::PlainHash,
        select_paths,
    )
    .unwrap();
    assert_eq!(from_cold.arc().root_hash(&alg).unwrap(), full_root);
    assert_eq!(
        from_cold.arc().root_hash(&alg).unwrap(),
        in_mem.arc().root_hash(&alg).unwrap()
    );

    // Only root + meta should be read; slots[0] and owners["alice"] blocks stay unread.
    let reads = counting.counters().gets;
    assert!(
        reads < full_block_count as u64,
        "expected sparse cold projection to read fewer than all {full_block_count} blocks, got {reads}"
    );

    // 3. Pack into a portable ProjectedBundle and hydrate on the guest side.
    let bundle = ProjectedBundle::from_selection(&from_cold).unwrap();
    assert_eq!(bundle.root, full_root);
    assert!(
        bundle.blocks.len() < full_block_count,
        "projected bundle must omit ungranted sibling blocks ({} vs {})",
        bundle.blocks.len(),
        full_block_count
    );

    let guest_arc = bundle.hydrate_for_paths(&pool, desc, select_paths).unwrap();
    assert_eq!(guest_arc.root_hash(&alg).unwrap(), full_root);

    // 4. Tampering with a bundle block must fail digest verification on hydrate.
    let mut tampered = bundle.clone();
    if let Some(bytes) = tampered.blocks.get_mut(&full_root) {
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
    }
    assert!(
        tampered
            .hydrate_for_paths(&pool, desc, select_paths)
            .is_err(),
        "tampered bundle block must be rejected"
    );
}
