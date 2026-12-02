use buffa::Message as _;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, EnumDescriptorProto, EnumValueDescriptorProto, FeatureSet,
    FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet, FileOptions,
    MessageOptions, OneofDescriptorProto,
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

#[test]
fn generates_node_view_and_compiled_trait_for_editions_oneof_maps_and_any() {
    let any_file = FileDescriptorProto {
        name: Some("google/protobuf/any.proto".into()),
        package: Some("google.protobuf".into()),
        syntax: Some("proto3".into()),
        message_type: vec![DescriptorProto {
            name: Some("Any".into()),
            field: vec![
                fdp(
                    "type_url",
                    1,
                    Label::LABEL_OPTIONAL,
                    Type::TYPE_STRING,
                    None,
                ),
                fdp("value", 2, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            ],
            ..Default::default()
        }],
        ..Default::default()
    };

    let entry = DescriptorProto {
        name: Some("LabelsEntry".into()),
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            fdp("value", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let k_a = FieldDescriptorProto {
        oneof_index: Some(0),
        ..fdp("text", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None)
    };
    let k_b = FieldDescriptorProto {
        oneof_index: Some(0),
        ..fdp(
            "payload",
            4,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".google.protobuf.Any"),
        )
    };

    let env = DescriptorProto {
        name: Some("Envelope".into()),
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("kind".into()),
            ..Default::default()
        }],
        nested_type: vec![entry],
        field: vec![
            fdp("id", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None),
            k_a,
            fdp("seq", 3, Label::LABEL_OPTIONAL, Type::TYPE_UINT32, None),
            k_b,
            fdp(
                "labels",
                5,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".ring0.v1.Envelope.LabelsEntry"),
            ),
        ],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("ring0.proto".into()),
        package: Some("ring0.v1".into()),
        edition: Some(Edition::EDITION_2023),
        syntax: Some("editions".into()),
        options: Some(FileOptions {
            features: Some(FeatureSet {
                field_presence: Some(
                    buffa_descriptor::generated::descriptor::feature_set::FieldPresence::IMPLICIT,
                ),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        message_type: vec![env],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![any_file, file],
        ..Default::default()
    };

    let bytes = fds.encode_to_vec();

    let mut cfg = protoarc_build::Config::new();
    cfg.descriptor_set_bytes(bytes)
        .packages(&["ring0.v1"])
        .module_root("crate::proto_gen");

    let generated = cfg.generate_to_string().unwrap();
    assert!(generated.contains("pub trait ProtoArcCompiled"));
    assert!(generated.contains("fn protoarc_tree_hash_in("));
    assert!(!generated.contains("protoarc_tree_hash_with_profile"));
    assert!(!generated.contains("ProtoArcProfile"));
    assert!(generated.contains("impl ::protoarc_rule::NodeView<::protoarc_rule::TreeHash> for crate::proto_gen::ring0::v1::Envelope"));
    assert!(generated.contains(
        "struct __Ext_google_protobuf_Any<'a>(&'a ::buffa_types::google::protobuf::Any)"
    ));
    assert!(
        generated.contains("impl ProtoArcCompiled for crate::proto_gen::ring0::v1::Envelope {}")
    );

    let p1 = generated.find("visitor.visit_scalar(1u32").unwrap();
    let p2 = generated.find("visitor.visit_string(2u32").unwrap();
    let p3 = generated.find("visitor.visit_scalar(3u32").unwrap();
    let p4 = generated.find("visitor.visit_message_node(4u32").unwrap();
    let p5 = generated.find("visitor.visit_map(5u32").unwrap();
    assert!(p1 < p2 && p2 < p3 && p3 < p4 && p4 < p5);
}

#[test]
fn proto2_required_and_editions_legacy_required_are_always_present_and_support_closed_enums() {
    let color_enum = EnumDescriptorProto {
        name: Some("Color".into()),
        value: vec![
            EnumValueDescriptorProto {
                name: Some("COLOR_RED".into()),
                number: Some(0),
                ..Default::default()
            },
            EnumValueDescriptorProto {
                name: Some("COLOR_BLUE".into()),
                number: Some(2),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let p2_msg = DescriptorProto {
        name: Some("Proto2Req".into()),
        field: vec![
            fdp("req_num", 1, Label::LABEL_REQUIRED, Type::TYPE_INT32, None),
            fdp("req_str", 2, Label::LABEL_REQUIRED, Type::TYPE_STRING, None),
            fdp(
                "req_color",
                3,
                Label::LABEL_REQUIRED,
                Type::TYPE_ENUM,
                Some(".req.v1.Color"),
            ),
            fdp(
                "rep_colors",
                4,
                Label::LABEL_REPEATED,
                Type::TYPE_ENUM,
                Some(".req.v1.Color"),
            ),
            fdp("opt_num", 5, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
        ],
        ..Default::default()
    };

    let ed_legacy = FieldDescriptorProto {
        options: Some(FieldOptions {
            features: Some(FeatureSet {
                field_presence: Some(
                    buffa_descriptor::generated::descriptor::feature_set::FieldPresence::LEGACY_REQUIRED,
                ),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        ..fdp("legacy_u64", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None)
    };
    let ed_msg = DescriptorProto {
        name: Some("EditionsLegacyReq".into()),
        field: vec![ed_legacy],
        ..Default::default()
    };

    let p2_file = FileDescriptorProto {
        name: Some("req_p2.proto".into()),
        package: Some("req.v1".into()),
        syntax: Some("proto2".into()),
        enum_type: vec![color_enum],
        message_type: vec![p2_msg],
        ..Default::default()
    };

    let ed_file = FileDescriptorProto {
        name: Some("req_ed.proto".into()),
        package: Some("req.ed".into()),
        edition: Some(Edition::EDITION_2023),
        syntax: Some("editions".into()),
        message_type: vec![ed_msg],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![p2_file, ed_file],
        ..Default::default()
    };

    let mut cfg = protoarc_build::Config::new();
    cfg.descriptor_set_bytes(fds.encode_to_vec())
        .packages(&["req.v1", "req.ed"])
        .module_root("crate::proto_gen");

    let generated = cfg.generate_to_string().unwrap();

    // Required scalars/strings/enums must NOT use `Option::Some(...)` or `!= 0` / `!is_empty()`,
    // so zero/empty required values always count in `field_count()` and visit unconditionally.
    assert!(
        generated.contains("if true { count += 1; }"),
        "expected unconditional required count in:\n{generated}"
    );
    assert!(
        generated.contains("visitor.visit_scalar(1u32, ::protoarc_rule::Scalar::Int32(*&self.req_num))?;")
            && generated.contains("visitor.visit_string(2u32, self.req_str.as_str())?;")
            && generated.contains(
                "visitor.visit_scalar(3u32, ::protoarc_rule::Scalar::Enum((&self.req_color).to_i32()))?;"
            ),
        "expected unconditional visits for proto2 required fields in:\n{generated}"
    );
    assert!(
        generated.contains(
            "visitor.visit_scalar(1u32, ::protoarc_rule::Scalar::Uint64(*&self.legacy_u64))?;"
        ),
        "expected unconditional visit for Editions LEGACY_REQUIRED field in:\n{generated}"
    );
    assert!(
        generated.contains(
            "struct __Rep_req_v1_Proto2Req_4<'a, __E: ::buffa::Enumeration>(&'a [::buffa::EnumValue<__E>]);"
        ),
        "expected closed/open generic Enumeration slice wrapper in:\n{generated}"
    );
    assert!(
        generated.contains("if let ::core::option::Option::Some(__val) = &self.opt_num"),
        "optional proto2 field still uses Option::Some in:\n{generated}"
    );
}
