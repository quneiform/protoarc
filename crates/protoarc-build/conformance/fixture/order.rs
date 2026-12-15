// The `acme.Order` descriptor set the projected-view generator is held to: included by
// `build.rs`, which generates the views from it, and by `tests/`, which checks the generated
// text. proto2, so `OrderStatus` is a closed enum and scalar fields have explicit presence.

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

/// The paths both views materialize; every other field of `acme.Order` stays an opaque sibling.
const ORDER_VIEW_PATHS: &[&str] = &["id", "count", "shipping.city", "status"];
