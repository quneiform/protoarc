// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
    OneofDescriptorProto, field_descriptor_proto,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, MapKey as ReflectMapKey, MapValue, ReflectMessageMut, Value,
};
use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, HasherAlg, RuleHasher, RuleHasherAlg, Sha256Alg,
};
use protoarc_tree::{
    FieldPath, FieldValue, MapKey, ProtoArc, ProtoNode, RedactionMode, Scalar,
    provisional_chunk_config,
};
use protoarc_wire::{
    CanonicalScheme, EncodingScheme, ExactScheme, ImplementationScheme, PackageSemVer,
    PackageVersionRange, ProtoArcWireExt, SchemeError, WireError, from_wire, root_from_wire,
    root_from_wire_with, root_from_wire_with_scheme, roots_from_wire,
};
use sha2::Digest as _;

#[derive(Debug, Clone)]
struct AltTestHasher(sha2::Sha256);

impl RuleHasher for AltTestHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(2) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };

    fn new() -> Self {
        let mut h = sha2::Sha256::new();
        h.update(b"wire-alt-2:");
        Self(h)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

fn field(
    name: &str,
    number: i32,
    label: field_descriptor_proto::Label,
    ty: field_descriptor_proto::Type,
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

fn map_entry_desc(
    name: &str,
    key_ty: field_descriptor_proto::Type,
    val_ty: field_descriptor_proto::Type,
    val_type_name: Option<&str>,
) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.into()),
        field: vec![
            field(
                "key",
                1,
                field_descriptor_proto::Label::LABEL_OPTIONAL,
                key_ty,
                None,
            ),
            field(
                "value",
                2,
                field_descriptor_proto::Label::LABEL_OPTIONAL,
                val_ty,
                val_type_name,
            ),
        ],
        options: buffa::MessageField::some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: Value) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.set(fd, val);
}

fn build_test_pool() -> Arc<DescriptorPool> {
    use field_descriptor_proto::{Label, Type};

    let sub = DescriptorProto {
        name: Some("Sub".into()),
        field: vec![
            field("x", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("y", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let mut oa = field("oa", 20, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None);
    oa.oneof_index = Some(0);
    let mut ob = field(
        "ob",
        21,
        Label::LABEL_OPTIONAL,
        Type::TYPE_MESSAGE,
        Some(".test.Sub"),
    );
    ob.oneof_index = Some(0);

    let msg = DescriptorProto {
        name: Some("Msg".into()),
        field: vec![
            field("i32", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("s", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            field("b", 3, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            field("flt", 4, Label::LABEL_OPTIONAL, Type::TYPE_FLOAT, None),
            field("dbl", 5, Label::LABEL_OPTIONAL, Type::TYPE_DOUBLE, None),
            field("nums", 6, Label::LABEL_REPEATED, Type::TYPE_SINT32, None),
            field("tags", 7, Label::LABEL_REPEATED, Type::TYPE_STRING, None),
            field(
                "sub",
                8,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".test.Sub"),
            ),
            field(
                "subs",
                9,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Sub"),
            ),
            field(
                "kv",
                10,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Msg.KvEntry"),
            ),
            field(
                "sub_map",
                11,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Msg.SubMapEntry"),
            ),
            oa,
            ob,
        ],
        nested_type: vec![
            map_entry_desc("KvEntry", Type::TYPE_INT64, Type::TYPE_STRING, None),
            map_entry_desc(
                "SubMapEntry",
                Type::TYPE_STRING,
                Type::TYPE_MESSAGE,
                Some(".test.Sub"),
            ),
        ],
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("choice".into()),
            ..Default::default()
        }],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("test.proto".into()),
        package: Some("test".into()),
        syntax: Some("proto3".into()),
        message_type: vec![sub, msg],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    Arc::new(DescriptorPool::decode(fds.encode_to_vec().as_slice()).unwrap())
}

#[test]
fn implementation_scheme_buffa_0_9_and_semver_and_unsupported() {
    let pool = build_test_pool();
    let msg_idx = pool.message_index("test.Msg").unwrap();
    let desc = pool.message(msg_idx);
    let sub_idx = pool.message_index("test.Sub").unwrap();

    // SemVer 2.0.0 prerelease precedence check.
    let v_alpha = PackageSemVer::new(0, 9, 2, Some("alpha".into())).unwrap();
    let v_alpha1 = PackageSemVer::new(0, 9, 2, Some("alpha.1".into())).unwrap();
    let v_num = PackageSemVer::new(0, 9, 2, Some("1".into())).unwrap();
    let v_beta = PackageSemVer::new(0, 9, 2, Some("beta".into())).unwrap();
    let v_rel = PackageSemVer::stable(0, 9, 2);
    assert!(v_num < v_alpha);
    assert!(v_alpha < v_alpha1);
    assert!(v_alpha1 < v_beta);
    assert!(v_beta < v_rel);

    assert!(PackageSemVer::new(0, 9, 2, Some("".into())).is_err());
    assert!(PackageSemVer::new(0, 9, 2, Some("a..b".into())).is_err());
    assert!(PackageVersionRange::new(Some(v_rel.clone()), Some(v_rel.clone())).is_err());

    // Verified buffa 0.9 profile.
    let buffa_scheme = ImplementationScheme::buffa_0_9();
    assert_eq!(buffa_scheme.name(), "protoarc.encoding.Implementation");
    assert_eq!(buffa_scheme.version(), "1.0.0");
    assert_eq!(buffa_scheme.ecosystem(), "cargo");
    assert_eq!(buffa_scheme.package(), "buffa");
    assert!(buffa_scheme.options().is_empty());

    let mut sub_msg = DynamicMessage::new(Arc::clone(&pool), sub_idx);
    set_by_name(&mut sub_msg, "x", Value::I32(7));
    set_by_name(&mut sub_msg, "y", Value::String("hello".into()));

    let mut msg = DynamicMessage::new(Arc::clone(&pool), msg_idx);
    set_by_name(&mut msg, "i32", Value::I32(-1));
    set_by_name(
        &mut msg,
        "nums",
        Value::List(vec![Value::I32(-1), Value::I32(2)]),
    );
    set_by_name(&mut msg, "sub", Value::Message(sub_msg));
    let kv = MapValue::from_entries(vec![
        (ReflectMapKey::I64(2), Value::String("two".into())),
        (ReflectMapKey::I64(-1), Value::String("neg".into())),
    ]);
    set_by_name(&mut msg, "kv", Value::Map(kv));

    let wire = buffa_scheme.encode(&pool, desc, &msg).unwrap();
    buffa_scheme.check(&pool, desc, &wire).unwrap();

    // ProtoArc -> ImplementationScheme::encode_node roundtrip matches buffa output.
    let arc =
        ProtoArc::from_wire_with_scheme(&buffa_scheme, &pool, desc, &wire, RedactionMode::None)
            .unwrap();
    assert_eq!(
        arc.to_wire_with_scheme(&buffa_scheme, &pool, desc).unwrap(),
        wire
    );

    // Non-canonical inputs (reordered fields, padded varint, implicit default) rejected.
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x12, 0x01, b'a', 0x08, 0x01]),
        Err(SchemeError::NonCanonical { .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x08, 0x81, 0x00]),
        Err(SchemeError::NonCanonical { .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x08, 0x00]),
        Err(SchemeError::NonCanonical { .. })
    ));
    // Duplicate singular field and unpacked packable repeated rejected by buffa 0.9 check.
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x08, 0x01, 0x08, 0x02]),
        Err(SchemeError::NonCanonical { .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x30, 0x01, 0x30, 0x02]),
        Err(SchemeError::NonCanonical { .. })
    ));

    // Unverified packages, wider ranges, and unsupported options return SchemeError::Unsupported.
    let prost = ImplementationScheme::new(
        "cargo",
        "prost",
        Some(
            PackageVersionRange::new(
                Some(PackageSemVer::stable(0, 13, 0)),
                Some(PackageSemVer::stable(0, 14, 0)),
            )
            .unwrap(),
        ),
        vec![],
    )
    .unwrap();
    assert!(matches!(
        prost.check(&pool, desc, &wire),
        Err(SchemeError::Unsupported(_))
    ));
    assert!(matches!(
        prost.encode(&pool, desc, &msg),
        Err(SchemeError::Unsupported(_))
    ));
    assert!(matches!(
        prost.encode_node(&pool, desc, arc.root()),
        Err(SchemeError::Unsupported(_))
    ));

    let too_wide = ImplementationScheme::new(
        "cargo",
        "buffa",
        Some(
            PackageVersionRange::new(
                Some(PackageSemVer::stable(0, 9, 0)),
                Some(PackageSemVer::stable(1, 0, 0)),
            )
            .unwrap(),
        ),
        vec![],
    )
    .unwrap();
    assert!(matches!(
        too_wide.check(&pool, desc, &wire),
        Err(SchemeError::Unsupported(_))
    ));

    let with_opt = ImplementationScheme::new(
        "cargo",
        "buffa",
        buffa_scheme.versions().cloned(),
        vec!["deterministic".into()],
    )
    .unwrap();
    assert!(matches!(
        with_opt.check(&pool, desc, &wire),
        Err(SchemeError::Unsupported(_))
    ));
}

#[test]
fn one_pass_root_from_wire_matches_from_wire_across_all_edge_cases() {
    let pool = build_test_pool();
    let desc = pool.message_by_name("test.Msg").unwrap();
    let sha = Sha256Alg::new();
    let alt = RuleHasherAlg::<AltTestHasher>::new();
    let cfg = provisional_chunk_config();

    // 1. Reordered fields + implicit default override (i32 = 5 followed by i32 = 0 -> dropped)
    let reordered_and_override = [
        0x08, 0x05, // field 1 = 5
        0x12, 0x02, b'h', b'i', // field 2 = "hi"
        0x08, 0x00, // field 1 = 0 (implicit default overrides 5!)
    ];
    let arc1 = from_wire(&pool, desc, &reordered_and_override, RedactionMode::None).unwrap();
    assert_eq!(
        root_from_wire(&pool, desc, &reordered_and_override, RedactionMode::None).unwrap(),
        arc1.tree_hash()
    );

    // 2. Split singular sub-message merging + implicit default inside sub-message
    let split_sub = [
        0x42, 0x02, 0x08, 0x05, // sub { x: 5 }
        0x42, 0x04, 0x12, 0x02, b'o', b'k', // sub { y: "ok" }
        0x42, 0x02, 0x08, 0x00, // sub { x: 0 } -> clears x!
    ];
    let arc2 = from_wire(&pool, desc, &split_sub, RedactionMode::None).unwrap();
    assert_eq!(
        root_from_wire(&pool, desc, &split_sub, RedactionMode::None).unwrap(),
        arc2.tree_hash()
    );
    assert_eq!(arc2.get(&FieldPath::fields(&[8, 1])).unwrap(), None);

    // 3. Oneof eviction in Exact mode: valid sub-message evicted by oa
    let oneof_evict_valid = [
        0xaa, 0x01, 0x02, 0x08, 0x09, // field 21 (ob) = Sub { x: 9 }
        0xa0, 0x01, 0x07, // field 20 (oa) = 7 -> evicts ob
    ];
    let arc3 = from_wire(&pool, desc, &oneof_evict_valid, RedactionMode::None).unwrap();
    assert_eq!(
        root_from_wire(&pool, desc, &oneof_evict_valid, RedactionMode::None).unwrap(),
        arc3.tree_hash()
    );

    // 4. Oneof eviction of MALFORMED sub-message (invalid UTF-8 in Sub.y) MUST still error!
    let oneof_evict_bad = [
        0xaa, 0x01, 0x04, 0x12, 0x02, 0xff, 0xfe, // field 21 (ob) = Sub { y: invalid utf8 }
        0xa0, 0x01, 0x07, // field 20 (oa) = 7 -> evicts ob
    ];
    assert_eq!(
        from_wire(&pool, desc, &oneof_evict_bad, RedactionMode::None).unwrap_err(),
        WireError::InvalidUtf8
    );
    assert_eq!(
        root_from_wire(&pool, desc, &oneof_evict_bad, RedactionMode::None).unwrap_err(),
        WireError::InvalidUtf8
    );

    // 5. Large bytes chunk tree + repeated + maps + unknown fields + multi-algorithm cuts
    let mut big_fields = BTreeMap::new();
    big_fields.insert(1, FieldValue::Scalar(Scalar::Int32(42)));
    big_fields.insert(3, FieldValue::bytes(vec![0x5Au8; 600])); // > 256 inline threshold
    big_fields.insert(
        6,
        FieldValue::repeated(vec![
            FieldValue::Scalar(Scalar::Int32(-1)),
            FieldValue::Scalar(Scalar::Int32(2)),
        ]),
    );
    big_fields.insert(
        9,
        FieldValue::repeated(vec![FieldValue::Message(protoarc_tree::NodeRef::hot(
            ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(3)))]),
                vec![],
            ),
        ))]),
    );
    big_fields.insert(
        11,
        FieldValue::map(BTreeMap::from([(
            MapKey::from("m"),
            FieldValue::Message(protoarc_tree::NodeRef::hot(ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(2, FieldValue::string("val"))]),
                vec![],
            ))),
        )])),
    );
    let mut big_wire = ProtoArc::new(RedactionMode::None, big_fields, vec![])
        .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
        .unwrap();
    // Append unknown field 99 = varint 1
    big_wire.extend_from_slice(&[0x98, 0x06, 0x01]);

    let decoded_big = from_wire(&pool, desc, &big_wire, RedactionMode::None).unwrap();
    let expected_roots = decoded_big.roots(&[&sha, &alt]).unwrap();
    let one_pass_roots = roots_from_wire(
        &pool,
        desc,
        &big_wire,
        &[&sha, &alt],
        &cfg,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(one_pass_roots[0], expected_roots[&AlgorithmId::SHA256]);
    assert_eq!(one_pass_roots[1], expected_roots[&alt.algorithm_id()]);

    // Custom ChunkTreeConfig parity (small inline threshold 8)
    let small_cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let r_small = root_from_wire_with(
        &pool,
        desc,
        &big_wire,
        &sha,
        &small_cfg,
        RedactionMode::None,
    )
    .unwrap();
    assert_ne!(r_small, one_pass_roots[0]);

    // root_from_wire_with_scheme matches CanonicalScheme check
    assert!(matches!(
        root_from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            desc,
            &big_wire,
            &[&sha],
            &cfg,
            RedactionMode::None
        ),
        Err(WireError::Scheme(SchemeError::UnknownField {
            field_number: 99
        }))
    ));
    assert!(
        root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &big_wire,
            &[&sha],
            &cfg,
            RedactionMode::None
        )
        .is_ok()
    );
}

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[test]
fn property_2000_mutations_one_pass_root_equals_from_wire_tree_hash() {
    let pool = build_test_pool();
    let msg_idx = pool.message_index("test.Msg").unwrap();
    let desc = pool.message(msg_idx);
    let sub_idx = pool.message_index("test.Sub").unwrap();

    let mut sub_msg = DynamicMessage::new(Arc::clone(&pool), sub_idx);
    set_by_name(&mut sub_msg, "x", Value::I32(11));
    set_by_name(&mut sub_msg, "y", Value::String("abc".into()));

    let mut msg = DynamicMessage::new(Arc::clone(&pool), msg_idx);
    set_by_name(&mut msg, "i32", Value::I32(-5));
    set_by_name(&mut msg, "s", Value::String("hello".into()));
    set_by_name(&mut msg, "flt", Value::F32(1.5));
    set_by_name(
        &mut msg,
        "nums",
        Value::List(vec![Value::I32(-2), Value::I32(7)]),
    );
    set_by_name(&mut msg, "sub", Value::Message(sub_msg));
    let kv = MapValue::from_entries(vec![(ReflectMapKey::I64(1), Value::String("one".into()))]);
    set_by_name(&mut msg, "kv", Value::Map(kv));
    let seed = msg.encode_to_vec();

    let mut rng = XorShift64(0x517c_c1b7_2722_0a95);
    for _ in 0..2_000 {
        let mut buf = seed.clone();
        let ops = 1 + rng.next_usize(4);
        for _ in 0..ops {
            match rng.next_usize(5) {
                0 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf[i] ^= 1u8 << rng.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = rng.next_u64() as u8;
                }
                2 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf.remove(i);
                }
                3 => {
                    let i = rng.next_usize(buf.len() + 1);
                    buf.insert(i, rng.next_u64() as u8);
                }
                _ => {
                    let len = rng.next_usize(buf.len() + 1);
                    buf.truncate(len);
                }
            }
        }
        let expected = from_wire(&pool, desc, &buf, RedactionMode::None).map(|a| a.tree_hash());
        let actual = root_from_wire(&pool, desc, &buf, RedactionMode::None);
        match (actual, expected) {
            (Ok(a), Ok(e)) => assert_eq!(a, e, "hash mismatch for buf {buf:02x?}"),
            (Err(_), Err(_)) => {}
            (a, e) => panic!("ok/err mismatch for buf {buf:02x?}: actual={a:?}, expected={e:?}"),
        }
    }
}

#[cfg(feature = "mmap")]
#[test]
fn frozen_leaf_ext_as_buffa_view_works() {
    use buffa_descriptor::generated::descriptor::{
        FieldDescriptorProto, FieldDescriptorProtoView, field_descriptor_proto,
    };
    use protoarc_tree::SlabPin;
    use protoarc_wire::FrozenLeafExt;

    let msg = FieldDescriptorProto {
        name: Some("mmap_wire_test".to_owned()),
        number: Some(7),
        label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
        r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
        ..Default::default()
    };
    let frozen = SlabPin::freeze_bytes(&msg.encode_to_vec()).unwrap();
    let view: FieldDescriptorProtoView<'_> = frozen.as_buffa_view().unwrap();
    assert_eq!(view.name, Some("mmap_wire_test"));
    assert_eq!(view.number, Some(7));
}

#[test]
fn bug6_map_value_max_wire_depth_parity_between_from_wire_and_root_from_wire() {
    use field_descriptor_proto::{Label, Type};

    let sub = DescriptorProto {
        name: Some("Sub".into()),
        field: vec![
            field("x", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field(
                "next",
                3,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".probe.Sub"),
            ),
            field(
                "sub_map",
                4,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".probe.Sub.SubMapEntry"),
            ),
        ],
        nested_type: vec![map_entry_desc(
            "SubMapEntry",
            Type::TYPE_INT32,
            Type::TYPE_MESSAGE,
            Some(".probe.Sub"),
        )],
        ..Default::default()
    };
    let msg = DescriptorProto {
        name: Some("Msg".into()),
        field: vec![field(
            "sub",
            9,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".probe.Sub"),
        )],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("probe.proto".into()),
        package: Some("probe".into()),
        syntax: Some("proto3".into()),
        message_type: vec![sub, msg],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    let pool = DescriptorPool::decode(fds.encode_to_vec().as_slice()).unwrap();
    let desc = pool.message_by_name("probe.Msg").unwrap();
    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();

    // Challenger 2's exact 315-byte depth-101 map<int32, Sub> vector (99 outer + map entry + value Sub).
    let map_val_depth_101: Vec<u8> = vec![
        0x4a, 0xf2, 0x01, 0x1a, 0xef, 0x01, 0x1a, 0xec, 0x01, 0x1a, 0xe9, 0x01, 0x1a, 0xe6, 0x01,
        0x1a, 0xe3, 0x01, 0x1a, 0xe0, 0x01, 0x1a, 0xdd, 0x01, 0x1a, 0xda, 0x01, 0x1a, 0xd7, 0x01,
        0x1a, 0xd4, 0x01, 0x1a, 0xd1, 0x01, 0x1a, 0xce, 0x01, 0x1a, 0xcb, 0x01, 0x1a, 0xc8, 0x01,
        0x1a, 0xc5, 0x01, 0x1a, 0xc2, 0x01, 0x1a, 0xbf, 0x01, 0x1a, 0xbc, 0x01, 0x1a, 0xb9, 0x01,
        0x1a, 0xb6, 0x01, 0x1a, 0xb3, 0x01, 0x1a, 0xb0, 0x01, 0x1a, 0xad, 0x01, 0x1a, 0xaa, 0x01,
        0x1a, 0xa7, 0x01, 0x1a, 0xa4, 0x01, 0x1a, 0xa1, 0x01, 0x1a, 0x9e, 0x01, 0x1a, 0x9b, 0x01,
        0x1a, 0x98, 0x01, 0x1a, 0x95, 0x01, 0x1a, 0x92, 0x01, 0x1a, 0x8f, 0x01, 0x1a, 0x8c, 0x01,
        0x1a, 0x89, 0x01, 0x1a, 0x86, 0x01, 0x1a, 0x83, 0x01, 0x1a, 0x80, 0x01, 0x1a, 0x7e, 0x1a,
        0x7c, 0x1a, 0x7a, 0x1a, 0x78, 0x1a, 0x76, 0x1a, 0x74, 0x1a, 0x72, 0x1a, 0x70, 0x1a, 0x6e,
        0x1a, 0x6c, 0x1a, 0x6a, 0x1a, 0x68, 0x1a, 0x66, 0x1a, 0x64, 0x1a, 0x62, 0x1a, 0x60, 0x1a,
        0x5e, 0x1a, 0x5c, 0x1a, 0x5a, 0x1a, 0x58, 0x1a, 0x56, 0x1a, 0x54, 0x1a, 0x52, 0x1a, 0x50,
        0x1a, 0x4e, 0x1a, 0x4c, 0x1a, 0x4a, 0x1a, 0x48, 0x1a, 0x46, 0x1a, 0x44, 0x1a, 0x42, 0x1a,
        0x40, 0x1a, 0x3e, 0x1a, 0x3c, 0x1a, 0x3a, 0x1a, 0x38, 0x1a, 0x36, 0x1a, 0x34, 0x1a, 0x32,
        0x1a, 0x30, 0x1a, 0x2e, 0x1a, 0x2c, 0x1a, 0x2a, 0x1a, 0x28, 0x1a, 0x26, 0x1a, 0x24, 0x1a,
        0x22, 0x1a, 0x20, 0x1a, 0x1e, 0x1a, 0x1c, 0x1a, 0x1a, 0x1a, 0x18, 0x1a, 0x16, 0x1a, 0x14,
        0x1a, 0x12, 0x1a, 0x10, 0x1a, 0x0e, 0x1a, 0x0c, 0x1a, 0x0a, 0x1a, 0x08, 0x22, 0x06, 0x08,
        0x01, 0x12, 0x02, 0x08, 0x07,
    ];
    assert_eq!(
        from_wire(&pool, desc, &map_val_depth_101, RedactionMode::None).unwrap_err(),
        WireError::MaxDepthExceeded(100)
    );
    assert_eq!(
        root_from_wire(&pool, desc, &map_val_depth_101, RedactionMode::None).unwrap_err(),
        WireError::MaxDepthExceeded(100)
    );
    assert_eq!(
        roots_from_wire(
            &pool,
            desc,
            &map_val_depth_101,
            &[&sha],
            &cfg,
            RedactionMode::None
        )
        .unwrap_err(),
        WireError::MaxDepthExceeded(100)
    );
    assert!(matches!(
        root_from_wire_with_scheme(&ExactScheme, &pool, desc, &map_val_depth_101, &[], &cfg, RedactionMode::None),
        Err(WireError::Scheme(SchemeError::MalformedWire(msg))) if msg.contains("depth limit (100)")
    ));
    assert_eq!(
        root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &map_val_depth_101,
            &[&sha],
            &cfg,
            RedactionMode::None
        )
        .unwrap_err(),
        WireError::MaxDepthExceeded(100)
    );

    // Depth-100 (98 `next` links -> outer depth 98, map entry 99, map value 100) succeeds identically!
    let mut map_val_depth_100 = vec![0x4a, 0xef, 0x01];
    map_val_depth_100.extend_from_slice(&map_val_depth_101[6..]);
    let arc_100 = from_wire(&pool, desc, &map_val_depth_100, RedactionMode::None).unwrap();
    assert_eq!(
        root_from_wire(&pool, desc, &map_val_depth_100, RedactionMode::None).unwrap(),
        arc_100.tree_hash()
    );
    assert_eq!(
        root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &map_val_depth_100,
            &[&sha],
            &cfg,
            RedactionMode::None
        )
        .unwrap(),
        vec![arc_100.tree_hash()]
    );
    assert_eq!(
        root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &map_val_depth_100,
            &[],
            &cfg,
            RedactionMode::None
        )
        .unwrap(),
        Vec::new()
    );

    // Omitted map value field 2 at outer depth 99 (entry at depth 100) succeeds identically!
    let mut map_noval_depth_100 = Vec::new();
    let mut inner = vec![0x22, 0x02, 0x08, 0x01]; // sub_map { key: 1 } (no value field 2)
    for _ in 0..98 {
        let mut next = vec![0x1a];
        buffa::encoding::encode_varint(inner.len() as u64, &mut next);
        next.extend_from_slice(&inner);
        inner = next;
    }
    map_noval_depth_100.push(0x4a);
    buffa::encoding::encode_varint(inner.len() as u64, &mut map_noval_depth_100);
    map_noval_depth_100.extend_from_slice(&inner);

    let arc_noval = from_wire(&pool, desc, &map_noval_depth_100, RedactionMode::None).unwrap();
    assert_eq!(
        root_from_wire(&pool, desc, &map_noval_depth_100, RedactionMode::None).unwrap(),
        arc_noval.tree_hash()
    );
    assert_eq!(
        root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &map_noval_depth_100,
            &[&sha],
            &cfg,
            RedactionMode::None
        )
        .unwrap(),
        vec![arc_noval.tree_hash()]
    );
}

#[test]
fn bug7_implementation_scheme_rejects_implicit_defaults_and_matches_roundtrip() {
    let pool = build_test_pool();
    let msg_idx = pool.message_index("test.Msg").unwrap();
    let desc = pool.message(msg_idx);
    let sub_idx = pool.message_index("test.Sub").unwrap();
    let buffa_scheme = ImplementationScheme::buffa_0_9();

    // Explicit implicit-presence defaults rejected at top-level and nested sub-message.
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x08, 0x00]), // i32 = 0
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x12, 0x00]), // s = ""
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x25, 0x00, 0x00, 0x00, 0x00]), // flt = +0.0
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));
    assert!(matches!(
        buffa_scheme.check(&pool, desc, &[0x42, 0x02, 0x08, 0x00]), // sub { x: 0 }
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));

    // -0.0 is non-default per buffa/proto3 bit-pattern rules and round-trips identically.
    let neg_zero_wire = [0x25, 0x00, 0x00, 0x00, 0x80];
    buffa_scheme.check(&pool, desc, &neg_zero_wire).unwrap();
    let arc_nz = ProtoArc::from_wire_with_scheme(
        &buffa_scheme,
        &pool,
        desc,
        &neg_zero_wire,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(
        arc_nz
            .to_wire_with_scheme(&buffa_scheme, &pool, desc)
            .unwrap(),
        neg_zero_wire
    );

    // ImplementationScheme::encode omits implicit-presence defaults (matching check and encode_node).
    let mut sub_default = DynamicMessage::new(Arc::clone(&pool), sub_idx);
    set_by_name(&mut sub_default, "x", Value::I32(0));
    let mut msg = DynamicMessage::new(Arc::clone(&pool), msg_idx);
    set_by_name(&mut msg, "i32", Value::I32(0));
    set_by_name(&mut msg, "s", Value::String(String::new()));
    set_by_name(&mut msg, "flt", Value::F32(0.0));
    set_by_name(&mut msg, "sub", Value::Message(sub_default));
    let encoded = buffa_scheme.encode(&pool, desc, &msg).unwrap();
    assert_eq!(encoded, vec![0x42, 0x00]); // empty sub message preserved, implicit defaults omitted
    buffa_scheme.check(&pool, desc, &encoded).unwrap();
    let arc_enc =
        ProtoArc::from_wire_with_scheme(&buffa_scheme, &pool, desc, &encoded, RedactionMode::None)
            .unwrap();
    assert_eq!(
        arc_enc
            .to_wire_with_scheme(&buffa_scheme, &pool, desc)
            .unwrap(),
        encoded
    );

    // DynamicMessage with -0.0 emits -0.0 and passes check.
    let mut msg_nz = DynamicMessage::new(Arc::clone(&pool), msg_idx);
    set_by_name(&mut msg_nz, "flt", Value::F32(-0.0));
    let encoded_nz = buffa_scheme.encode(&pool, desc, &msg_nz).unwrap();
    assert_eq!(encoded_nz, neg_zero_wire);
    buffa_scheme.check(&pool, desc, &encoded_nz).unwrap();
}

#[test]
fn wire_depth_limit_parity_for_repeated_singular_and_map_truncated_and_empty_payloads() {
    use field_descriptor_proto::{Label, Type};
    use protoarc_wire::from_wire_with_scheme;

    let node = DescriptorProto {
        name: Some("Node".into()),
        field: vec![
            field(
                "children",
                1,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".depth.Node"),
            ),
            field(
                "next",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".depth.Node"),
            ),
            field(
                "map_children",
                3,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".depth.Node.MapChildrenEntry"),
            ),
            field("tag", 4, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
        ],
        nested_type: vec![map_entry_desc(
            "MapChildrenEntry",
            Type::TYPE_INT32,
            Type::TYPE_MESSAGE,
            Some(".depth.Node"),
        )],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("depth.proto".into()),
        package: Some("depth".into()),
        syntax: Some("proto3".into()),
        message_type: vec![node],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    let pool = DescriptorPool::decode(fds.encode_to_vec().as_slice()).unwrap();
    let desc = pool.message_by_name("depth.Node").unwrap();
    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();

    let wrap_depth = |layers: usize, field_num: u8, inner: Vec<u8>| -> Vec<u8> {
        let tag = (field_num << 3) | 2;
        let mut buf = inner;
        for _ in 0..layers {
            let mut next = vec![tag];
            buffa::encoding::encode_varint(buf.len() as u64, &mut next);
            next.extend_from_slice(&buf);
            buf = next;
        }
        buf
    };

    let assert_all_err = |buf: &[u8], expected: WireError| {
        assert_eq!(
            from_wire(&pool, desc, buf, RedactionMode::None).unwrap_err(),
            expected
        );
        assert_eq!(
            root_from_wire(&pool, desc, buf, RedactionMode::None).unwrap_err(),
            expected
        );
        assert_eq!(
            roots_from_wire(&pool, desc, buf, &[&sha], &cfg, RedactionMode::None).unwrap_err(),
            expected
        );
        assert_eq!(
            root_from_wire_with_scheme(
                &ExactScheme,
                &pool,
                desc,
                buf,
                &[&sha],
                &cfg,
                RedactionMode::None
            )
            .unwrap_err(),
            expected
        );
    };

    // 1. Depth-100 wrapping truncated Repeated Message ([0x0a, 0x05]) -> UnexpectedEof
    let rep_trunc = wrap_depth(100, 2, vec![0x0a, 0x05]);
    assert_all_err(&rep_trunc, WireError::UnexpectedEof);

    // 2. Depth-100 wrapping truncated Singular Message ([0x12, 0x05]) -> UnexpectedEof
    let sing_trunc = wrap_depth(100, 2, vec![0x12, 0x05]);
    assert_all_err(&sing_trunc, WireError::UnexpectedEof);

    // 3. Depth-99 wrapping map entry whose Node value is truncated ([0x1a, 0x04, 0x08, 0x01, 0x12, 0x05]) -> UnexpectedEof
    let map_trunc = wrap_depth(99, 2, vec![0x1a, 0x04, 0x08, 0x01, 0x12, 0x05]);
    assert_all_err(&map_trunc, WireError::UnexpectedEof);

    // 4. Depth-100 wrapping empty Repeated/Singular Message (with and without trailing truncated scalar) -> MaxDepthExceeded(100)
    for inner in [
        vec![0x0a, 0x00],
        vec![0x12, 0x00],
        vec![0x0a, 0x00, 0x20, 0x80],
        vec![0x12, 0x00, 0x20, 0x80],
    ] {
        let buf = wrap_depth(100, 2, inner);
        assert_all_err(&buf, WireError::MaxDepthExceeded(100));
    }

    // 4b. Depth-99 wrapping map entry with empty value followed by invalid/truncated sibling inside entry or parent -> MaxDepthExceeded(100)
    let map_empty_then_trunc_entry_sibling =
        wrap_depth(99, 2, vec![0x1a, 0x06, 0x08, 0x01, 0x12, 0x00, 0x20, 0x80]);
    assert_all_err(
        &map_empty_then_trunc_entry_sibling,
        WireError::MaxDepthExceeded(100),
    );
    let map_empty_then_trunc_parent_sibling =
        wrap_depth(99, 2, vec![0x1a, 0x04, 0x08, 0x01, 0x12, 0x00, 0x20, 0x80]);
    assert_all_err(
        &map_empty_then_trunc_parent_sibling,
        WireError::MaxDepthExceeded(100),
    );

    // 5. Depth-99 wrapping empty Repeated/Singular Message -> succeeds identically
    for inner in [vec![0x0a, 0x00], vec![0x12, 0x00]] {
        let buf = wrap_depth(99, 2, inner);
        let arc = from_wire(&pool, desc, &buf, RedactionMode::None).unwrap();
        assert_eq!(
            root_from_wire(&pool, desc, &buf, RedactionMode::None).unwrap(),
            arc.tree_hash()
        );
        assert_eq!(
            root_from_wire_with_scheme(
                &ExactScheme,
                &pool,
                desc,
                &buf,
                &[&sha],
                &cfg,
                RedactionMode::None
            )
            .unwrap(),
            vec![arc.tree_hash()]
        );
        assert_eq!(
            root_from_wire_with_scheme(
                &CanonicalScheme,
                &pool,
                desc,
                &buf,
                &[&sha],
                &cfg,
                RedactionMode::None
            )
            .unwrap(),
            vec![arc.tree_hash()]
        );
    }

    // 6. Depth-100 Repeated Message with non-minimal length varint ([0x0a, 0x80, 0x00]) under CanonicalScheme
    let rep_nonminimal = wrap_depth(100, 2, vec![0x0a, 0x80, 0x00]);
    assert!(matches!(
        from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            desc,
            &rep_nonminimal,
            RedactionMode::None
        ),
        Err(WireError::Scheme(SchemeError::NonCanonical { rule: 2, .. }))
    ));
    assert!(matches!(
        root_from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            desc,
            &rep_nonminimal,
            &[&sha],
            &cfg,
            RedactionMode::None
        ),
        Err(WireError::Scheme(SchemeError::NonCanonical { rule: 2, .. }))
    ));
}

#[test]
fn from_wire_protonode_nodeview_matches_root_from_wire_with_custom_chunk_config() {
    use field_descriptor_proto::{Label, Type};
    use protoarc_rule::{
        DecodedValue, decode_node_block as rule_decode_node_block,
        encode_node_block as rule_encode_node_block, hash_node_dyn, verify_stored_block_sha256,
    };

    let root = DescriptorProto {
        name: Some("RootMsg".into()),
        field: vec![
            field("blob", 1, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            field("text", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("nodeview_cfg.proto".into()),
        package: Some("test".into()),
        syntax: Some("proto3".into()),
        message_type: vec![root],
        ..Default::default()
    };
    let pool = Arc::new(
        DescriptorPool::new(FileDescriptorSet {
            file: vec![file],
            ..Default::default()
        })
        .unwrap(),
    );
    let root_idx = pool.message_index("test.RootMsg").unwrap();
    let root_desc = pool.message(root_idx);

    let sha = Sha256Alg::new();
    let small_cfg = ChunkTreeConfig::new(16, 64, 2).unwrap();
    let large_cfg = ChunkTreeConfig::new(512, 4096, 4).unwrap();

    // Scenario a: 257-byte bytes + string.
    let payload_257 = vec![0x42u8; 257];
    let text_257 = "a".repeat(257);
    let mut msg_257 = DynamicMessage::new(Arc::clone(&pool), root_idx);
    set_by_name(&mut msg_257, "blob", Value::Bytes(payload_257));
    set_by_name(&mut msg_257, "text", Value::String(text_257));
    let wire_257 = msg_257.encode_to_vec();

    let expected_257 = root_from_wire_with(
        &pool,
        root_desc,
        &wire_257,
        &sha,
        &small_cfg,
        RedactionMode::None,
    )
    .unwrap();
    let arc_257 = from_wire(&pool, root_desc, &wire_257, RedactionMode::None).unwrap();

    let h_before = hash_node_dyn(
        &sha,
        &small_cfg,
        RedactionMode::None,
        arc_257.root().as_ref(),
    )
    .unwrap();
    let b_before =
        rule_encode_node_block(arc_257.root().as_ref(), &small_cfg, RedactionMode::None).unwrap();
    assert_eq!(h_before, expected_257);
    verify_stored_block_sha256(*expected_257.as_bytes(), &b_before, RedactionMode::None).unwrap();

    // Populate provisional_chunk_config() cache via tree_hash().
    let _ = arc_257.tree_hash();

    let h_after = hash_node_dyn(
        &sha,
        &small_cfg,
        RedactionMode::None,
        arc_257.root().as_ref(),
    )
    .unwrap();
    let b_after =
        rule_encode_node_block(arc_257.root().as_ref(), &small_cfg, RedactionMode::None).unwrap();
    assert_eq!(h_after, expected_257);
    assert_eq!(b_before, b_after);
    verify_stored_block_sha256(*expected_257.as_bytes(), &b_after, RedactionMode::None).unwrap();

    // Scenario b: 300-byte bytes + string under large_cfg (512 threshold) after tree_hash().
    let payload_300 = vec![0x99u8; 300];
    let text_300 = "b".repeat(300);
    let mut msg_300 = DynamicMessage::new(Arc::clone(&pool), root_idx);
    set_by_name(&mut msg_300, "blob", Value::Bytes(payload_300.clone()));
    set_by_name(&mut msg_300, "text", Value::String(text_300.clone()));
    let wire_300 = msg_300.encode_to_vec();

    let expected_300 = root_from_wire_with(
        &pool,
        root_desc,
        &wire_300,
        &sha,
        &large_cfg,
        RedactionMode::None,
    )
    .unwrap();
    let arc_300 = from_wire(&pool, root_desc, &wire_300, RedactionMode::None).unwrap();
    let _ = arc_300.tree_hash();

    let h_300_after = hash_node_dyn(
        &sha,
        &large_cfg,
        RedactionMode::None,
        arc_300.root().as_ref(),
    )
    .unwrap();
    let b_300_after =
        rule_encode_node_block(arc_300.root().as_ref(), &large_cfg, RedactionMode::None).unwrap();
    assert_eq!(h_300_after, expected_300);
    verify_stored_block_sha256(*expected_300.as_bytes(), &b_300_after, RedactionMode::None)
        .unwrap();

    let decoded_300 = rule_decode_node_block(&b_300_after, None).unwrap();
    assert_eq!(
        decoded_300.fields.get(&1),
        Some(&DecodedValue::BytesInline(payload_300))
    );
    assert_eq!(
        decoded_300.fields.get(&2),
        Some(&DecodedValue::StringInline(text_300))
    );
}

// ── List collections: tree root == one-pass root ────

const LIST_FIELDS: [(i32, &str); 6] = [
    (1, "varints"),
    (2, "fixeds"),
    (3, "names"),
    (4, "blobs"),
    (5, "big_blobs"),
    (6, "items"),
];

fn lists_pool() -> Arc<DescriptorPool> {
    use field_descriptor_proto::{Label, Type};
    let item = DescriptorProto {
        name: Some("Item".into()),
        field: vec![
            field("id", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None),
            field("name", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };
    let lists = DescriptorProto {
        name: Some("Lists".into()),
        field: vec![
            field("varints", 1, Label::LABEL_REPEATED, Type::TYPE_INT64, None),
            field("fixeds", 2, Label::LABEL_REPEATED, Type::TYPE_FIXED64, None),
            field("names", 3, Label::LABEL_REPEATED, Type::TYPE_STRING, None),
            field("blobs", 4, Label::LABEL_REPEATED, Type::TYPE_BYTES, None),
            field(
                "big_blobs",
                5,
                Label::LABEL_REPEATED,
                Type::TYPE_BYTES,
                None,
            ),
            field(
                "items",
                6,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".lists.Item"),
            ),
            field("tick", 7, Label::LABEL_OPTIONAL, Type::TYPE_UINT32, None),
        ],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("lists.proto".into()),
            package: Some("lists".into()),
            syntax: Some("proto3".into()),
            message_type: vec![item, lists],
            ..Default::default()
        }],
        ..Default::default()
    };
    Arc::new(DescriptorPool::new(fds).unwrap())
}

fn list_item(pool: &Arc<DescriptorPool>, i: usize) -> DynamicMessage {
    let item_idx = pool.message_index("lists.Item").unwrap();
    let mut item = DynamicMessage::new(Arc::clone(pool), item_idx);
    set_by_name(&mut item, "id", Value::U64(i as u64 + 1));
    set_by_name(&mut item, "name", Value::String(format!("item-{i}")));
    item
}

fn list_values(pool: &Arc<DescriptorPool>, number: i32, n: usize) -> Vec<Value> {
    (0..n)
        .map(|i| match number {
            1 => Value::I64(i as i64 * 7919 + 1),
            2 => Value::U64(i as u64 * 31 + 1),
            3 => Value::String(format!("line {i}")),
            4 => Value::Bytes((i as u32 + 1).to_le_bytes().to_vec()),
            5 => Value::Bytes(vec![(i % 251) as u8 + 1; 300]),
            _ => Value::Message(list_item(pool, i)),
        })
        .collect()
}

#[test]
fn list_collections_one_pass_root_equals_tree_root_for_every_element_kind_and_length() {
    let pool = lists_pool();
    let lists_idx = pool.message_index("lists.Lists").unwrap();
    let desc = pool.message(lists_idx);
    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();
    for n in [
        protoarc_rule::COLLECTION_THRESHOLD,
        protoarc_rule::COLLECTION_THRESHOLD + 1,
        10_000,
    ] {
        // Each kind alone, then every kind in one message.
        let mut all = DynamicMessage::new(Arc::clone(&pool), lists_idx);
        for (number, name) in LIST_FIELDS {
            let values = list_values(&pool, number, n);
            let mut one = DynamicMessage::new(Arc::clone(&pool), lists_idx);
            set_by_name(&mut one, name, Value::List(values.clone()));
            set_by_name(&mut all, name, Value::List(values));
            let bytes = one.encode_to_vec();
            let tree = from_wire(&pool, desc, &bytes, RedactionMode::None).unwrap();
            let one_pass =
                roots_from_wire(&pool, desc, &bytes, &[&sha], &cfg, RedactionMode::None).unwrap();
            assert_eq!(one_pass, vec![tree.tree_hash()], "{name} x{n}");
            let levels = tree.root().list_levels(&sha, number as u32).unwrap();
            assert_eq!(
                levels.is_some(),
                n > protoarc_rule::COLLECTION_THRESHOLD,
                "{name} x{n}"
            );
        }
        set_by_name(&mut all, "tick", Value::U32(9));
        let bytes = all.encode_to_vec();
        let tree = from_wire(&pool, desc, &bytes, RedactionMode::None).unwrap();
        assert_eq!(
            roots_from_wire(&pool, desc, &bytes, &[&sha], &cfg, RedactionMode::None).unwrap(),
            vec![tree.tree_hash()],
            "all kinds x{n}"
        );
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[test]
fn list_collections_from_exact_bytes_with_interleaved_unpacked_elements() {
    let pool = lists_pool();
    let lists_idx = pool.message_index("lists.Lists").unwrap();
    let desc = pool.message(lists_idx);
    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();
    for n in [
        protoarc_rule::COLLECTION_THRESHOLD,
        protoarc_rule::COLLECTION_THRESHOLD + 1,
        300,
    ] {
        // The canonical encoding: packed `varints`, then `items`, then `tick`.
        let mut canonical = DynamicMessage::new(Arc::clone(&pool), lists_idx);
        set_by_name(
            &mut canonical,
            "varints",
            Value::List(list_values(&pool, 1, n)),
        );
        set_by_name(
            &mut canonical,
            "items",
            Value::List(list_values(&pool, 6, n)),
        );
        set_by_name(&mut canonical, "tick", Value::U32(9));
        let canonical_root =
            from_wire(&pool, desc, &canonical.encode_to_vec(), RedactionMode::None)
                .unwrap()
                .tree_hash();

        // The same message as Exact bytes: each `varints` element unpacked, alternating with
        // the `items` elements, `tick` in the middle, so neither list's elements are
        // consecutive.
        let mut exact = Vec::new();
        for i in 0..n {
            exact.push(1 << 3); // field 1, varint
            put_varint(&mut exact, i as u64 * 7919 + 1);
            let item = list_item(&pool, i).encode_to_vec();
            exact.push((6 << 3) | 2);
            put_varint(&mut exact, item.len() as u64);
            exact.extend_from_slice(&item);
            if i == n / 2 {
                exact.push(7 << 3);
                put_varint(&mut exact, 9);
            }
        }
        let tree = from_wire(&pool, desc, &exact, RedactionMode::None).unwrap();
        assert_eq!(tree.tree_hash(), canonical_root, "x{n}: tree root");
        let one_pass = root_from_wire_with_scheme(
            &ExactScheme,
            &pool,
            desc,
            &exact,
            &[&sha],
            &cfg,
            RedactionMode::None,
        )
        .unwrap();
        assert_eq!(one_pass, vec![canonical_root], "x{n}: one-pass root");
    }
}

// ── One-pass rooter across both redaction modes and hash algorithms ────

#[test]
fn one_pass_rooter_gives_plain_hash_roots_under_sha256_and_blake3() {
    use protoarc_rule::{AlgorithmId, Blake3Alg, HasherAlg};
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let cfg = provisional_chunk_config();
    let pool = lists_pool();
    let lists_idx = pool.message_index("lists.Lists").unwrap();
    let desc = pool.message(lists_idx);
    for n in [
        protoarc_rule::COLLECTION_THRESHOLD,
        protoarc_rule::COLLECTION_THRESHOLD + 1,
        2_000,
    ] {
        let mut all = DynamicMessage::new(Arc::clone(&pool), lists_idx);
        for (number, name) in LIST_FIELDS {
            set_by_name(&mut all, name, Value::List(list_values(&pool, number, n)));
        }
        set_by_name(&mut all, "tick", Value::U32(9));
        let bytes = all.encode_to_vec();
        for mode in [RedactionMode::None, RedactionMode::PlainHash] {
            let tree = from_wire(&pool, desc, &bytes, mode).unwrap();
            let roots = tree.roots(&algs).unwrap();
            let one_pass = roots_from_wire(&pool, desc, &bytes, &algs, &cfg, mode).unwrap();
            assert_eq!(
                one_pass,
                vec![roots[&AlgorithmId::SHA256], roots[&AlgorithmId::BLAKE3]],
                "{mode} x{n}"
            );
        }
        let none = roots_from_wire(&pool, desc, &bytes, &algs, &cfg, RedactionMode::None).unwrap();
        let plain =
            roots_from_wire(&pool, desc, &bytes, &algs, &cfg, RedactionMode::PlainHash).unwrap();
        assert_ne!(none[0], plain[0]);
        assert_ne!(none[1], plain[1]);
    }
}
