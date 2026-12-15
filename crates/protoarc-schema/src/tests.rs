//! Regressions for defects found in review of `#[derive(Schema)]`: a conflicting type reached
//! only through a dependency or through its own file, an import's public flag lost from the
//! schema identity, and a oneof variant given twice.

use crate::descriptor::file_set;
use crate::info::{Cardinality, FieldInfo, Shape, TypeInfo, ValueKind};
use crate::wire::DecodeError;
use crate::{Described, Schema, SchemaError, identity_of};

#[derive(Schema)]
#[schema(name = "x.Leaf")]
struct LeafU32 {
    #[schema(tag = 1)]
    a: u32,
}

#[derive(Schema)]
#[schema(name = "x.Leaf")]
struct LeafString {
    #[schema(tag = 1)]
    b: String,
}

#[derive(Schema)]
#[schema(name = "x.Node")]
struct NodeOfU32 {
    #[schema(tag = 1)]
    leaf: LeafU32,
}

#[derive(Schema)]
#[schema(name = "x.Node")]
struct NodeOfString {
    #[schema(tag = 1)]
    leaf: LeafString,
}

#[derive(Schema)]
#[schema(name = "x.Root")]
struct Root {
    #[schema(tag = 1)]
    first: NodeOfU32,
    #[schema(tag = 2)]
    second: NodeOfString,
}

/// Two Rust types named `x.Leaf` with different fields are refused, whether they meet directly
/// or only through two `x.Node`s whose own descriptors are equal.
#[test]
fn a_conflicting_type_reached_through_an_equal_file_is_refused() {
    assert!(matches!(
        file_set(&[LeafU32::TYPE, LeafString::TYPE]),
        Err(SchemaError::FileCollision { .. })
    ));
    let refused = Root::file_set();
    assert!(
        matches!(refused, Err(SchemaError::FileCollision { ref file, .. }) if file == "x/leaf.proto"),
        "{refused:?}"
    );
}

/// Which import is public is part of a schema's identity: two sets that differ only in it
/// have different identities, however the imports are ordered.
#[test]
fn the_public_import_is_part_of_the_identity() {
    let mut set = NodeOfU32::file_set().unwrap();
    let mut other = LeafU32::file();
    other.name = Some("x/other.proto".into());
    other.message_type.clear();
    set.file.insert(0, other);
    let node = set.file.last_mut().unwrap();
    node.dependency = vec!["x/other.proto".into(), "x/leaf.proto".into()];
    node.public_dependency = vec![0];
    let other_public = identity_of(&set, "x.Node").unwrap();

    // The same imports in the other order, `x/other.proto` still public: the same identity.
    let node = set.file.last_mut().unwrap();
    node.dependency.reverse();
    node.public_dependency = vec![1];
    assert_eq!(identity_of(&set, "x.Node").unwrap(), other_public);

    // `x/leaf.proto` public instead: a different identity.
    set.file.last_mut().unwrap().public_dependency = vec![0];
    assert_ne!(identity_of(&set, "x.Node").unwrap(), other_public);

    // A weak import is remapped the same way.
    let node = set.file.last_mut().unwrap();
    node.public_dependency.clear();
    node.weak_dependency = vec![1];
    let other_weak = identity_of(&set, "x.Node").unwrap();
    let node = set.file.last_mut().unwrap();
    node.dependency.reverse();
    node.weak_dependency = vec![0];
    assert_eq!(identity_of(&set, "x.Node").unwrap(), other_weak);
}

#[derive(Schema, Debug, PartialEq)]
#[schema(name = "x.Action")]
enum Action {
    #[schema(tag = 1)]
    Add {
        #[schema(tag = 1)]
        a: u32,
        #[schema(tag = 2)]
        b: u32,
    },
    #[schema(tag = 2)]
    Stop,
}

/// A oneof variant given twice is refused, as a singular message field given twice is: the
/// derive does not merge messages.
#[test]
fn a_oneof_variant_given_twice_is_refused() {
    // `add { a: 5 }` then `add { b: 6 }`.
    assert!(matches!(
        Action::decode(&[10, 2, 8, 5, 10, 2, 16, 6]),
        Err(DecodeError::DuplicateMessageField { .. })
    ));
    // `stop` twice.
    assert!(matches!(
        Action::decode(&[18, 0, 18, 0]),
        Err(DecodeError::DuplicateMessageField { .. })
    ));
    // Different variants: the last one set is the value, as protobuf has it.
    assert_eq!(
        Action::decode(&[18, 0, 10, 2, 8, 5]).unwrap(),
        Action::Add { a: 5, b: 0 }
    );
    assert_eq!(Action::decode(&[10, 2, 8, 5, 18, 0]).unwrap(), Action::Stop);
}

#[derive(Schema)]
#[schema(name = "x.Item")]
struct ItemLeaf {
    #[schema(tag = 1)]
    value: u64,
}

#[derive(Schema)]
#[schema(name = "x.Item")]
struct ItemOfLeaves {
    #[schema(tag = 1)]
    children: Vec<ItemLeaf>,
}

#[derive(Schema)]
#[schema(name = "x.Item")]
struct ItemOfItems {
    #[schema(tag = 1)]
    children: Vec<ItemOfItems>,
}

/// Two Rust types named `x.Item`, one holding the other, are refused: they give one file with
/// one descriptor and different wire forms. A type holding itself is one type and is accepted.
#[test]
fn a_conflicting_type_in_its_own_file_is_refused() {
    let refused = ItemOfLeaves::file_set();
    assert!(
        matches!(refused, Err(SchemaError::FileCollision { ref file, .. }) if file == "x/item.proto"),
        "{refused:?}"
    );
    assert_eq!(ItemOfItems::file_set().unwrap().file.len(), 1);
    // The two encodings disagree: what one writes the other does not read.
    let bytes = ItemOfLeaves {
        children: vec![ItemLeaf { value: 42 }],
    }
    .encode();
    assert!(ItemOfItems::decode(&bytes).is_err());
}

fn leaf_u32() -> &'static TypeInfo {
    LeafU32::TYPE
}

static HAND_CHOICE: TypeInfo = TypeInfo {
    full_name: "x.Hand",
    package: "x",
    file: "x/hand.proto",
    docs: &[],
    shape: Shape::Message {
        fields: &[FieldInfo {
            name: "leaf",
            number: 1,
            docs: &[],
            cardinality: Cardinality::OneofMember,
            kind: ValueKind::Message(leaf_u32),
        }],
        oneof: Some("choice"),
        nested: &[],
    },
};

/// A oneof member whose message is a top-level type in another file brings that file in: only
/// the messages nested in a type are left out of its dependencies.
#[test]
fn a_oneof_member_from_another_file_is_a_dependency() {
    let set = file_set(&[&HAND_CHOICE]).unwrap();
    let names: Vec<_> = set
        .file
        .iter()
        .map(|f| f.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["x/leaf.proto", "x/hand.proto"]);
}
