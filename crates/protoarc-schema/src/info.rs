//! What `#[derive(Schema)]` records about a type, as `'static` data the descriptor builder
//! ([`crate::descriptor`]) turns into a `FileDescriptorProto`.
//!
//! The derive writes one [`TypeInfo`] per type, and one per variant message of a data enum.
//! References to other types are function pointers, so two types may refer to each other
//! without a cycle in constant evaluation.

/// A protobuf scalar a Rust field type maps to. Floating-point kinds are absent on purpose:
/// the derive refuses `f32` and `f64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarKind {
    Uint32,
    Uint64,
    Int32,
    Int64,
    Bool,
    String,
    Bytes,
}

/// What one element of a field holds.
#[derive(Clone, Copy, Debug)]
pub enum ValueKind {
    Scalar(ScalarKind),
    /// A message: a derived struct, a data enum's wrapper, or a data enum's variant message.
    Message(fn() -> &'static TypeInfo),
    /// A proto enum: a derived enum of unit variants.
    Enum(fn() -> &'static TypeInfo),
}

/// How many values a field holds, and how presence is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cardinality {
    /// A plain field: the file's IMPLICIT presence for scalars and enums; a message field has
    /// presence of its own.
    Singular,
    /// `Option<T>`: `features.field_presence = EXPLICIT` for scalars and enums; for a message
    /// it is the same descriptor as `Singular`, since a message field already has presence.
    Optional,
    /// `Vec<T>`: `repeated`, packed for scalars other than strings and bytes, and for enums.
    Repeated,
    /// A member of the message's one oneof (a data enum's variant).
    OneofMember,
}

/// One field of a message.
#[derive(Clone, Copy, Debug)]
pub struct FieldInfo {
    pub name: &'static str,
    pub number: u32,
    /// The field's doc comment, one line per `///` line, without the leading `///`.
    pub docs: &'static [&'static str],
    pub cardinality: Cardinality,
    pub kind: ValueKind,
}

/// One value of a proto enum.
#[derive(Clone, Copy, Debug)]
pub struct EnumValueInfo {
    pub name: &'static str,
    pub number: i32,
    pub docs: &'static [&'static str],
}

/// The shape of a described type.
#[derive(Clone, Copy, Debug)]
pub enum Shape {
    Message {
        fields: &'static [FieldInfo],
        /// The name of the message's one real oneof, for a data enum's wrapper.
        oneof: Option<&'static str>,
        /// Messages declared inside this one: a data enum's variant messages.
        nested: &'static [fn() -> &'static TypeInfo],
    },
    Enum {
        values: &'static [EnumValueInfo],
    },
}

/// A described type: a message or a proto enum.
#[derive(Clone, Copy, Debug)]
pub struct TypeInfo {
    /// The fully qualified name, without a leading dot: `pkg.v1.Name`, or `pkg.v1.Outer.Inner`
    /// for a variant message.
    pub full_name: &'static str,
    pub package: &'static str,
    /// The `.proto` file name the type's descriptor is placed in: `pkg/v1/name.proto`. A variant
    /// message lives in its wrapper's file.
    pub file: &'static str,
    pub docs: &'static [&'static str],
    pub shape: Shape,
}

impl TypeInfo {
    /// The name inside its parent (the last dotted segment).
    pub fn short_name(&self) -> &'static str {
        match self.full_name.rfind('.') {
            Some(dot) => &self.full_name[dot + 1..],
            None => self.full_name,
        }
    }
}

/// The function a [`ValueKind`] holds to refer to a type, for any `T` the derive described.
pub fn type_info_of<T: crate::Described>() -> &'static TypeInfo {
    T::TYPE
}
