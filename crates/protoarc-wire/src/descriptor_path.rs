//! Descriptor-guided field paths over `buffa-reflect` `DynamicMessage`s: resolution of
//! numbered paths (mirroring `buf.validate.FieldPath`) into typed canonical paths, overlap
//! classification, edition-aware presence, reads, writes, removals and index-preserving
//! projection.
//!
//! The structural, descriptor-free path used to address a `ProtoArc` tree is
//! [`protoarc_rule::FieldPath`]; [`CanonicalFieldPath::to_structural`] and
//! [`PathElement::from_structural`] convert between the two.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use buffa::Enumeration as _;
use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::Type as ProtoFieldType;
use buffa_reflect::{
    DescriptorPool, DynamicMessage, FieldDescriptor, Kind, MapKey, MessageDescriptor,
    Value as BuffaValue,
};
use bytes::Bytes;
use protoarc_rule::{
    FieldPath as StructuralFieldPath, MapKey as StructuralMapKey, PathStep as StructuralPathStep,
    Subscript as StructuralSubscript,
};
use thiserror::Error;

/// Errors from resolving, reading, writing and projecting descriptor-guided paths.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("descriptor error: {0}")]
    Descriptor(String),
    /// The root schema named by a path is not in the descriptor pool.
    #[error("unknown schema '{0}'")]
    UnknownSchema(String),
    #[error("repeated index {index} out of range for length {len}")]
    IndexOutOfRange { index: u64, len: usize },
}

pub type SharedSchemaDigestMap = Arc<HashMap<Box<str>, Bytes>>;

/// Shared, copy-on-write index mapping normalized schema/package/symbol names to exact
/// `FileDescriptorSet` bytes without cloning byte buffers across symbols or holders.
#[derive(Clone, Debug, Default)]
pub struct SchemaDigestIndex {
    shared: Option<SharedSchemaDigestMap>,
    overrides: HashMap<String, Bytes>,
}

impl SchemaDigestIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_shared(shared: SharedSchemaDigestMap) -> Self {
        Self {
            shared: Some(shared),
            overrides: HashMap::new(),
        }
    }

    pub fn shared_map(&self) -> Option<&SharedSchemaDigestMap> {
        self.shared.as_ref()
    }

    pub fn insert(&mut self, full_name: impl Into<String>, exact_bytes: impl Into<Bytes>) {
        let name = full_name.into();
        let bytes = exact_bytes.into();
        if self
            .shared
            .as_ref()
            .and_then(|m| m.get(name.as_str()))
            .is_some_and(|existing| existing == &bytes)
        {
            self.overrides.remove(name.as_str());
            return;
        }
        self.overrides.insert(name, bytes);
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.get_bytes(key).map(Bytes::as_ref)
    }

    pub fn get_bytes(&self, key: &str) -> Option<&Bytes> {
        self.overrides
            .get(key)
            .or_else(|| self.shared.as_ref().and_then(|m| m.get(key)))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.overrides.contains_key(key)
            || self.shared.as_ref().is_some_and(|m| m.contains_key(key))
    }

    pub fn len(&self) -> usize {
        match &self.shared {
            None => self.overrides.len(),
            Some(shared) if self.overrides.is_empty() => shared.len(),
            Some(shared) => {
                let extra = self
                    .overrides
                    .keys()
                    .filter(|k| !shared.contains_key(k.as_str()))
                    .count();
                shared.len() + extra
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty() && self.shared.as_ref().is_none_or(|m| m.is_empty())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_ref()))
            .chain(self.shared.iter().flat_map(|shared| {
                shared
                    .iter()
                    .filter(|(k, _)| !self.overrides.contains_key(k.as_ref()))
                    .map(|(k, v)| (k.as_ref(), v.as_ref()))
            }))
    }

    pub fn iter_bytes(&self) -> impl Iterator<Item = (&str, &Bytes)> {
        self.overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .chain(self.shared.iter().flat_map(|shared| {
                shared
                    .iter()
                    .filter(|(k, _)| !self.overrides.contains_key(k.as_ref()))
                    .map(|(k, v)| (k.as_ref(), v))
            }))
    }

    pub fn sync_from(&mut self, other: &Self) {
        if self.overrides.is_empty() {
            self.shared = other.shared.clone();
            self.overrides = other.overrides.clone();
            return;
        }
        let prev_overrides = std::mem::take(&mut self.overrides);
        self.shared = other.shared.clone();
        self.overrides = other.overrides.clone();
        for (k, v) in prev_overrides {
            if !self.contains_key(&k) {
                self.overrides.insert(k, v);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalSubscript {
    Index(u64),
    MapKey(CanonicalMapKey),
}

/// Ordered `MapKey` wrapper (`buffa_reflect::MapKey` already derives `Ord`, `Eq`, `Hash`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalMapKey(pub MapKey);

impl CanonicalMapKey {
    pub fn as_buffa(&self) -> &MapKey {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalStep {
    pub field_number: u32,
    pub subscript: Option<CanonicalSubscript>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalFieldPath {
    pub schema_full_name: String,
    pub steps: Vec<CanonicalStep>,
}

impl fmt::Display for CanonicalFieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.schema_full_name)?;
        for s in &self.steps {
            write!(f, "#{}", s.field_number)?;
            if let Some(sub) = &s.subscript {
                match sub {
                    CanonicalSubscript::Index(i) => write!(f, "[{i}]")?,
                    CanonicalSubscript::MapKey(k) => write!(f, "[{:?}]", k.0)?,
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlapKind {
    Disjoint,
    Identical,
    AncestorDescendant,
    OneofSibling,
    ListIndexShift,
}

fn kind_to_proto_type(kind: &Kind) -> Result<ProtoFieldType, PathError> {
    match kind {
        Kind::Double => Ok(ProtoFieldType::TYPE_DOUBLE),
        Kind::Float => Ok(ProtoFieldType::TYPE_FLOAT),
        Kind::Int64 => Ok(ProtoFieldType::TYPE_INT64),
        Kind::Uint64 => Ok(ProtoFieldType::TYPE_UINT64),
        Kind::Int32 => Ok(ProtoFieldType::TYPE_INT32),
        Kind::Fixed64 => Ok(ProtoFieldType::TYPE_FIXED64),
        Kind::Fixed32 => Ok(ProtoFieldType::TYPE_FIXED32),
        Kind::Bool => Ok(ProtoFieldType::TYPE_BOOL),
        Kind::String => Ok(ProtoFieldType::TYPE_STRING),
        Kind::Message(_) => Ok(ProtoFieldType::TYPE_MESSAGE),
        Kind::Bytes => Ok(ProtoFieldType::TYPE_BYTES),
        Kind::Uint32 => Ok(ProtoFieldType::TYPE_UINT32),
        Kind::Enum(_) => Ok(ProtoFieldType::TYPE_ENUM),
        Kind::Sfixed32 => Ok(ProtoFieldType::TYPE_SFIXED32),
        Kind::Sfixed64 => Ok(ProtoFieldType::TYPE_SFIXED64),
        Kind::Sint32 => Ok(ProtoFieldType::TYPE_SINT32),
        Kind::Sint64 => Ok(ProtoFieldType::TYPE_SINT64),
        other => Err(PathError::Unsupported(format!(
            "unsupported protobuf field kind {other:?}"
        ))),
    }
}

/// A subscript on one [`PathElement`], mirroring `buf.validate.FieldPathElement.subscript`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ElementSubscript {
    Index(u64),
    BoolKey(bool),
    IntKey(i64),
    UintKey(u64),
    StringKey(String),
}

/// One unresolved step of a numbered field path, mirroring `buf.validate.FieldPathElement`.
///
/// `field_name`, `field_type`, `key_type` and `value_type` are optional cross-checks: when
/// set, [`resolve_field_path`] refuses a path whose descriptor disagrees with them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathElement {
    pub field_number: Option<i32>,
    pub field_name: Option<String>,
    pub field_type: Option<ProtoFieldType>,
    pub key_type: Option<ProtoFieldType>,
    pub value_type: Option<ProtoFieldType>,
    pub subscript: Option<ElementSubscript>,
}

impl PathElement {
    /// A plain field step.
    pub fn field(field_number: i32) -> Self {
        Self {
            field_number: Some(field_number),
            ..Default::default()
        }
    }

    /// A field step with a subscript.
    pub fn subscripted(field_number: i32, subscript: ElementSubscript) -> Self {
        Self {
            field_number: Some(field_number),
            subscript: Some(subscript),
            ..Default::default()
        }
    }

    /// Unresolved elements for a structural [`StructuralFieldPath`].
    ///
    /// Field numbers above `i32::MAX` cannot name a protobuf field and are refused.
    pub fn from_structural(path: &StructuralFieldPath) -> Result<Vec<Self>, PathError> {
        path.steps()
            .iter()
            .map(|step| {
                let fnum = i32::try_from(step.field_number).map_err(|_| {
                    PathError::InvalidArgument(format!(
                        "invalid field_number {}",
                        step.field_number
                    ))
                })?;
                let subscript = match &step.subscript {
                    None => None,
                    Some(StructuralSubscript::Index(i)) => Some(ElementSubscript::Index(*i as u64)),
                    Some(StructuralSubscript::Key(key)) => Some(match key {
                        StructuralMapKey::Bool(b) => ElementSubscript::BoolKey(*b),
                        StructuralMapKey::Int(i) => ElementSubscript::IntKey(*i),
                        StructuralMapKey::Uint(u) => ElementSubscript::UintKey(*u),
                        StructuralMapKey::String(s) => ElementSubscript::StringKey(s.clone()),
                        other => {
                            return Err(PathError::Unsupported(format!(
                                "unsupported protoarc map key {other:?}"
                            )));
                        }
                    }),
                    Some(other) => {
                        return Err(PathError::Unsupported(format!(
                            "unsupported protoarc subscript {other:?}"
                        )));
                    }
                };
                Ok(Self {
                    field_number: Some(fnum),
                    subscript,
                    ..Default::default()
                })
            })
            .collect()
    }
}

/// Resolve `elements` against the message `schema_full_name` in `pool`.
///
/// Returns the root descriptor and the typed canonical path. Every intermediate step must
/// descend into a message, a repeated or map step that is not last must carry a subscript,
/// and map keys are narrowed to the descriptor's key kind.
pub fn resolve_field_path(
    pool: &DescriptorPool,
    schema_full_name: &str,
    elements: &[PathElement],
    allow_empty_elements: bool,
) -> Result<(MessageDescriptor, CanonicalFieldPath), PathError> {
    if schema_full_name.is_empty() {
        return Err(PathError::InvalidArgument(
            "schema full name must be non-empty".to_string(),
        ));
    }
    let root_desc = pool
        .get_message_by_name(schema_full_name)
        .ok_or_else(|| PathError::UnknownSchema(schema_full_name.to_string()))?;
    let steps = resolve_steps(&root_desc, elements, allow_empty_elements)?;
    Ok((
        root_desc,
        CanonicalFieldPath {
            schema_full_name: schema_full_name.to_string(),
            steps,
        },
    ))
}

/// Resolve `elements` starting at `root_desc` into canonical steps.
pub fn resolve_steps(
    root_desc: &MessageDescriptor,
    elements: &[PathElement],
    allow_empty_elements: bool,
) -> Result<Vec<CanonicalStep>, PathError> {
    if elements.is_empty() && !allow_empty_elements {
        return Err(PathError::InvalidArgument(
            "FieldPath requires at least one element".to_string(),
        ));
    }

    let mut cur_desc = root_desc.clone();
    let mut steps = Vec::with_capacity(elements.len());
    for (idx, elem) in elements.iter().enumerate() {
        let fnum_i32 = elem.field_number.ok_or_else(|| {
            PathError::InvalidArgument("FieldPathElement.field_number must be set".to_string())
        })?;
        let fnum = u32::try_from(fnum_i32)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                PathError::InvalidArgument(format!("invalid field_number {fnum_i32}"))
            })?;
        let fd = cur_desc.get_field_by_number(fnum).ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "field number {fnum} does not exist on '{}'",
                cur_desc.full_name()
            ))
        })?;

        if let Some(name) = &elem.field_name
            && name != fd.name()
        {
            return Err(PathError::InvalidArgument(format!(
                "field_name mismatch on '{}'#{}: expected '{}', got '{name}'",
                cur_desc.full_name(),
                fnum,
                fd.name()
            )));
        }
        if let Some(ft) = &elem.field_type {
            let expected_i32 = kind_to_proto_type(&fd.kind())?.to_i32();
            if ft.to_i32() != expected_i32 {
                return Err(PathError::InvalidArgument(format!(
                    "field_type mismatch on '{}'#{}: expected {expected_i32}, got {}",
                    cur_desc.full_name(),
                    fnum,
                    ft.to_i32()
                )));
            }
        }

        let is_last = idx + 1 == elements.len();
        let canon_sub = match &elem.subscript {
            None => {
                if !is_last {
                    if fd.is_list() || fd.is_map() {
                        return Err(PathError::InvalidArgument(format!(
                            "intermediate step '{}' must carry subscript for repeated/map field",
                            fd.full_name()
                        )));
                    }
                    match fd.kind() {
                        Kind::Message(next) => cur_desc = next,
                        _ => {
                            return Err(PathError::InvalidArgument(format!(
                                "cannot descend through non-message field '{}'",
                                fd.full_name()
                            )));
                        }
                    }
                }
                None
            }
            Some(ElementSubscript::Index(i)) => {
                if !fd.is_list() {
                    return Err(PathError::InvalidArgument(format!(
                        "index subscript requires repeated non-map field '{}'",
                        fd.full_name()
                    )));
                }
                if !is_last {
                    match fd.kind() {
                        Kind::Message(next) => cur_desc = next,
                        _ => {
                            return Err(PathError::InvalidArgument(format!(
                                "cannot descend through repeated non-message field '{}'",
                                fd.full_name()
                            )));
                        }
                    }
                }
                Some(CanonicalSubscript::Index(*i))
            }
            Some(sub) => {
                if !fd.is_map() {
                    return Err(PathError::InvalidArgument(format!(
                        "map subscript requires map field '{}'",
                        fd.full_name()
                    )));
                }
                let Kind::Message(entry) = fd.kind() else {
                    unreachable!("map field always has entry message");
                };
                let key_fd = entry
                    .get_field_by_number(1)
                    .ok_or_else(|| PathError::Descriptor("map entry missing key".into()))?;
                let val_fd = entry
                    .get_field_by_number(2)
                    .ok_or_else(|| PathError::Descriptor("map entry missing value".into()))?;
                if let Some(kt) = &elem.key_type
                    && kt.to_i32() != kind_to_proto_type(&key_fd.kind())?.to_i32()
                {
                    return Err(PathError::InvalidArgument(
                        "FieldPathElement.key_type mismatch".into(),
                    ));
                }
                if let Some(vt) = &elem.value_type
                    && vt.to_i32() != kind_to_proto_type(&val_fd.kind())?.to_i32()
                {
                    return Err(PathError::InvalidArgument(
                        "FieldPathElement.value_type mismatch".into(),
                    ));
                }
                let map_key = subscript_to_map_key(sub, &key_fd.kind())?;
                if !is_last {
                    match val_fd.kind() {
                        Kind::Message(next) => cur_desc = next,
                        _ => {
                            return Err(PathError::InvalidArgument(format!(
                                "cannot descend through non-message map value on '{}'",
                                fd.full_name()
                            )));
                        }
                    }
                }
                Some(CanonicalSubscript::MapKey(CanonicalMapKey(map_key)))
            }
        };

        steps.push(CanonicalStep {
            field_number: fnum,
            subscript: canon_sub,
        });
    }
    Ok(steps)
}

fn subscript_to_map_key(sub: &ElementSubscript, key_kind: &Kind) -> Result<MapKey, PathError> {
    match (sub, key_kind) {
        (ElementSubscript::BoolKey(b), Kind::Bool) => Ok(MapKey::Bool(*b)),
        (ElementSubscript::IntKey(i), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
            let n = i32::try_from(*i).map_err(|_| {
                PathError::InvalidArgument(format!("i32 map subscript overflow: {i}"))
            })?;
            Ok(MapKey::I32(n))
        }
        (ElementSubscript::IntKey(i), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => {
            Ok(MapKey::I64(*i))
        }
        (ElementSubscript::UintKey(u), Kind::Uint32 | Kind::Fixed32) => {
            let n = u32::try_from(*u).map_err(|_| {
                PathError::InvalidArgument(format!("u32 map subscript overflow: {u}"))
            })?;
            Ok(MapKey::U32(n))
        }
        (ElementSubscript::UintKey(u), Kind::Uint64 | Kind::Fixed64) => Ok(MapKey::U64(*u)),
        (ElementSubscript::StringKey(s), Kind::String) => Ok(MapKey::String(s.clone())),
        _ => Err(PathError::InvalidArgument(format!(
            "subscript {sub:?} does not match map key kind {key_kind:?}"
        ))),
    }
}

impl CanonicalMapKey {
    /// The structural (`protoarc-rule`) key: signed kinds widen to `Int`, unsigned to `Uint`.
    pub fn to_structural(&self) -> StructuralMapKey {
        match &self.0 {
            MapKey::Bool(b) => StructuralMapKey::Bool(*b),
            MapKey::I32(v) => StructuralMapKey::Int(i64::from(*v)),
            MapKey::I64(v) => StructuralMapKey::Int(*v),
            MapKey::U32(v) => StructuralMapKey::Uint(u64::from(*v)),
            MapKey::U64(v) => StructuralMapKey::Uint(*v),
            MapKey::String(s) => StructuralMapKey::String(s.clone()),
        }
    }

    /// Narrow a structural key to the descriptor's key kind.
    pub fn from_structural(key: &StructuralMapKey, key_kind: &Kind) -> Result<Self, PathError> {
        let typed = match (key, key_kind) {
            (StructuralMapKey::Bool(b), Kind::Bool) => MapKey::Bool(*b),
            (StructuralMapKey::Int(i), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
                let n = i32::try_from(*i).map_err(|_| {
                    PathError::InvalidArgument(format!("i32 map key overflow: {i}"))
                })?;
                MapKey::I32(n)
            }
            (StructuralMapKey::Int(i), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => {
                MapKey::I64(*i)
            }
            (StructuralMapKey::Uint(u), Kind::Uint32 | Kind::Fixed32) => {
                let n = u32::try_from(*u).map_err(|_| {
                    PathError::InvalidArgument(format!("u32 map key overflow: {u}"))
                })?;
                MapKey::U32(n)
            }
            (StructuralMapKey::Uint(u), Kind::Uint64 | Kind::Fixed64) => MapKey::U64(*u),
            (StructuralMapKey::String(s), Kind::String) => MapKey::String(s.clone()),
            _ => {
                return Err(PathError::InvalidArgument(format!(
                    "protoarc MapKey {key:?} incompatible with descriptor key kind {key_kind:?}"
                )));
            }
        };
        Ok(Self(typed))
    }
}

impl CanonicalStep {
    /// The structural (`protoarc-rule`) step. An index above `usize::MAX` is out of range.
    pub fn to_structural(&self) -> Result<StructuralPathStep, PathError> {
        let subscript = match &self.subscript {
            None => None,
            Some(CanonicalSubscript::Index(u)) => {
                let idx = usize::try_from(*u)
                    .map_err(|_| PathError::IndexOutOfRange { index: *u, len: 0 })?;
                Some(StructuralSubscript::Index(idx))
            }
            Some(CanonicalSubscript::MapKey(mk)) => {
                Some(StructuralSubscript::Key(mk.to_structural()))
            }
        };
        Ok(StructuralPathStep {
            field_number: self.field_number,
            subscript,
        })
    }
}

impl CanonicalFieldPath {
    /// The structural (`protoarc-rule`) path used to address a `ProtoArc` tree. An empty
    /// path names the whole message and has no structural form, so it is refused.
    pub fn to_structural(&self) -> Result<StructuralFieldPath, PathError> {
        if self.steps.is_empty() {
            return Err(PathError::InvalidArgument("empty FieldPath".into()));
        }
        let steps = self
            .steps
            .iter()
            .map(CanonicalStep::to_structural)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(StructuralFieldPath::new(steps))
    }
}

/// Classify whether two `CanonicalFieldPath`s overlap, including `oneof` siblings and
/// repeated-list index shifts when one operation removes an element.
pub fn classify_overlap(
    a: &CanonicalFieldPath,
    b: &CanonicalFieldPath,
    a_is_list_remove: bool,
    b_is_list_remove: bool,
    pool: &DescriptorPool,
) -> Result<OverlapKind, PathError> {
    if a.schema_full_name != b.schema_full_name {
        return Ok(OverlapKind::Disjoint);
    }
    let mut cur_desc = pool
        .get_message_by_name(&a.schema_full_name)
        .ok_or_else(|| {
            PathError::Descriptor(format!(
                "unknown schema '{}' in classify_overlap",
                a.schema_full_name
            ))
        })?;

    let min_len = a.steps.len().min(b.steps.len());
    for i in 0..min_len {
        let sa = &a.steps[i];
        let sb = &b.steps[i];
        if sa.field_number != sb.field_number {
            let fa = cur_desc
                .get_field_by_number(sa.field_number)
                .ok_or_else(|| {
                    PathError::Descriptor(format!(
                        "unknown field #{} on '{}' in classify_overlap",
                        sa.field_number,
                        cur_desc.full_name()
                    ))
                })?;
            let fb = cur_desc
                .get_field_by_number(sb.field_number)
                .ok_or_else(|| {
                    PathError::Descriptor(format!(
                        "unknown field #{} on '{}' in classify_overlap",
                        sb.field_number,
                        cur_desc.full_name()
                    ))
                })?;
            if let (Some(oa), Some(ob)) = (fa.containing_oneof(), fb.containing_oneof())
                && !oa.is_synthetic()
                && !ob.is_synthetic()
                && oa == ob
            {
                return Ok(OverlapKind::OneofSibling);
            }
            return Ok(OverlapKind::Disjoint);
        }

        let fd = cur_desc
            .get_field_by_number(sa.field_number)
            .ok_or_else(|| {
                PathError::Descriptor(format!(
                    "unknown field #{} on '{}' in classify_overlap",
                    sa.field_number,
                    cur_desc.full_name()
                ))
            })?;
        match (&sa.subscript, &sb.subscript) {
            (None, None) => {}
            (None, Some(_)) | (Some(_), None) => {
                return Ok(OverlapKind::AncestorDescendant);
            }
            (Some(CanonicalSubscript::Index(ia)), Some(CanonicalSubscript::Index(ib))) => {
                if ia != ib {
                    let a_removes_this = a_is_list_remove && i + 1 == a.steps.len();
                    let b_removes_this = b_is_list_remove && i + 1 == b.steps.len();
                    if (a_removes_this && *ib >= *ia) || (b_removes_this && *ia >= *ib) {
                        return Ok(OverlapKind::ListIndexShift);
                    }
                    return Ok(OverlapKind::Disjoint);
                }
            }
            (Some(CanonicalSubscript::MapKey(ka)), Some(CanonicalSubscript::MapKey(kb))) => {
                if ka != kb {
                    return Ok(OverlapKind::Disjoint);
                }
            }
            (Some(_), Some(_)) => return Ok(OverlapKind::Disjoint),
        }

        if i + 1 < min_len {
            if fd.is_map() {
                let Kind::Message(entry) = fd.kind() else {
                    return Err(PathError::Descriptor(format!(
                        "map field '{}' missing entry descriptor",
                        fd.full_name()
                    )));
                };
                let vf = entry.get_field_by_number(2).ok_or_else(|| {
                    PathError::Descriptor(format!(
                        "map entry '{}' missing value field",
                        entry.full_name()
                    ))
                })?;
                let Kind::Message(next) = vf.kind() else {
                    return Err(PathError::Descriptor(format!(
                        "intermediate map value on '{}' is not a message",
                        fd.full_name()
                    )));
                };
                cur_desc = next;
            } else if let Kind::Message(next) = fd.kind() {
                cur_desc = next;
            } else {
                return Err(PathError::Descriptor(format!(
                    "intermediate field '{}' is not a message",
                    fd.full_name()
                )));
            }
        }
    }

    if a.steps.len() == b.steps.len() {
        Ok(OverlapKind::Identical)
    } else {
        Ok(OverlapKind::AncestorDescendant)
    }
}

/// Returns `true` iff `ancestor` strictly covers `descendant` along a shared prefix.
pub fn path_covers_as_ancestor(
    ancestor: &CanonicalFieldPath,
    descendant: &CanonicalFieldPath,
) -> bool {
    if ancestor.schema_full_name != descendant.schema_full_name {
        return false;
    }
    let min_len = ancestor.steps.len().min(descendant.steps.len());
    for k in 0..min_len {
        if ancestor.steps[k].field_number != descendant.steps[k].field_number {
            return false;
        }
        if ancestor.steps[k].subscript.is_none() && descendant.steps[k].subscript.is_some() {
            return true;
        }
        if ancestor.steps[k].subscript.is_some() && descendant.steps[k].subscript.is_none() {
            return false;
        }
        if ancestor.steps[k].subscript != descendant.steps[k].subscript {
            return false;
        }
    }
    ancestor.steps.len() < descendant.steps.len()
}

pub fn is_terminal_list_index(path: &CanonicalFieldPath) -> bool {
    matches!(
        path.steps.last().and_then(|s| s.subscript.as_ref()),
        Some(CanonicalSubscript::Index(_))
    )
}

pub fn terminal_field_shape(
    root_desc: &MessageDescriptor,
    path: &CanonicalFieldPath,
) -> Result<(FieldDescriptor, Option<MessageDescriptor>, Kind), PathError> {
    let mut cur = root_desc.clone();
    for (idx, step) in path.steps.iter().enumerate() {
        let fd = cur.get_field_by_number(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();
        if is_last {
            match &step.subscript {
                None => {
                    let map_entry = if fd.is_map() {
                        match fd.kind() {
                            Kind::Message(entry) => Some(entry),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let kind = fd.kind();
                    return Ok((fd, map_entry, kind));
                }
                Some(CanonicalSubscript::Index(_)) => {
                    let kind = fd.kind();
                    return Ok((fd, None, kind));
                }
                Some(CanonicalSubscript::MapKey(_)) => {
                    let Kind::Message(entry) = fd.kind() else {
                        return Err(PathError::InvalidArgument("expected map".into()));
                    };
                    let val_fd = entry
                        .get_field_by_number(2)
                        .ok_or_else(|| PathError::Descriptor("map missing value".into()))?;
                    let kind = val_fd.kind();
                    return Ok((fd, None, kind));
                }
            }
        }
        cur = descend_message_descriptor(&fd, step.subscript.is_some())?;
    }
    Err(PathError::InvalidArgument(
        "empty FieldPath has no terminal field".to_string(),
    ))
}

fn descend_message_descriptor(
    fd: &FieldDescriptor,
    has_subscript: bool,
) -> Result<MessageDescriptor, PathError> {
    if fd.is_map() {
        if !has_subscript {
            return Err(PathError::InvalidArgument("map step missing key".into()));
        }
        let Kind::Message(entry) = fd.kind() else {
            return Err(PathError::InvalidArgument("expected map entry".into()));
        };
        let vf = entry
            .get_field_by_number(2)
            .ok_or_else(|| PathError::Descriptor("map entry missing value".into()))?;
        let Kind::Message(next) = vf.kind() else {
            return Err(PathError::InvalidArgument(
                "map value is not a message".into(),
            ));
        };
        Ok(next)
    } else if let Kind::Message(next) = fd.kind() {
        Ok(next)
    } else {
        Err(PathError::InvalidArgument(
            "intermediate field is not a message".into(),
        ))
    }
}

/// Resolve whether `fd` tracks explicit presence, honoring Protobuf Editions
/// `features.field_presence` (`buffa-reflect 0.9.2` defaults all `"editions"` singular
/// fields to `supports_presence() == true` without inspecting `FeatureSet`).
pub fn field_supports_presence(fd: &FieldDescriptor) -> bool {
    if fd.is_list() || fd.is_map() {
        return false;
    }
    if fd.containing_oneof().is_some() || matches!(fd.kind(), Kind::Message(_)) {
        return true;
    }
    let file = fd.parent_message().parent_file();
    if file.syntax() != "editions" {
        return fd.supports_presence();
    }
    let resolve_presence = |fp: Option<FieldPresence>| -> Option<bool> {
        match fp {
            Some(FieldPresence::IMPLICIT) => Some(false),
            Some(FieldPresence::EXPLICIT | FieldPresence::LEGACY_REQUIRED) => Some(true),
            Some(FieldPresence::FIELD_PRESENCE_UNKNOWN) | None => None,
        }
    };
    if let Some(res) = fd
        .descriptor_proto()
        .options
        .as_option()
        .and_then(|o| o.features.as_option())
        .and_then(|f| resolve_presence(f.field_presence))
    {
        return res;
    }
    let mut cur_msg = Some(fd.parent_message());
    while let Some(msg) = cur_msg {
        if let Some(res) = msg
            .descriptor_proto()
            .options
            .as_option()
            .and_then(|o| o.features.as_option())
            .and_then(|f| resolve_presence(f.field_presence))
        {
            return res;
        }
        cur_msg = msg.parent_message();
    }
    if let Some(res) = file
        .descriptor_proto()
        .options
        .as_option()
        .and_then(|o| o.features.as_option())
        .and_then(|f| resolve_presence(f.field_presence))
    {
        return res;
    }
    // Edition 2023 default is EXPLICIT.
    true
}

/// Exact-bit default check matching `protoarc_rule::Scalar::is_default` (so `-0.0` is non-default).
pub fn buffa_value_is_exact_default(val: &BuffaValue, kind: &Kind) -> bool {
    match val {
        BuffaValue::F32(v) => v.to_bits() == 0,
        BuffaValue::F64(v) => v.to_bits() == 0,
        _ => val.is_default(kind),
    }
}

/// Edition-aware `has_field` check for `DynamicMessage`, ensuring `IMPLICIT` Edition 2023
/// scalar/enum fields holding default values report `false` just like `proto3`, while
/// treating `-0.0` as non-default to match exact-bit `protoarc` semantics.
pub fn dynamic_has_field(msg: &DynamicMessage, fd: &FieldDescriptor) -> bool {
    let Some((_, v)) = msg.fields().find(|(f, _)| f.number() == fd.number()) else {
        return false;
    };
    if field_supports_presence(fd) || fd.is_list() || fd.is_map() {
        true
    } else {
        !buffa_value_is_exact_default(v, &fd.kind())
    }
}

/// Read value at `path` for a field read or projection. Returns `Ok(None)` if
/// an intermediate message is unset, a singular presence field is unset, an index is out
/// of range, or a map key is absent.
pub fn read_at_path(
    root: &DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<Option<BuffaValue>, PathError> {
    if path.steps.is_empty() {
        return Ok(Some(BuffaValue::Message(root.clone())));
    }
    let mut cur_msg = root;
    // Own intermediate clones when traversing inside list/map elements.
    let mut owned_holder: Option<DynamicMessage>;
    for (idx, step) in path.steps.iter().enumerate() {
        let desc = cur_msg.descriptor();
        let fd = desc.get_field_by_number(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();

        if is_last {
            return match &step.subscript {
                None => {
                    if (field_supports_presence(&fd) || fd.is_list() || fd.is_map())
                        && !dynamic_has_field(cur_msg, &fd)
                    {
                        Ok(None)
                    } else {
                        Ok(Some(cur_msg.get_field(&fd).into_owned()))
                    }
                }
                Some(CanonicalSubscript::Index(i)) => {
                    let Ok(u_idx) = usize::try_from(*i) else {
                        return Ok(None);
                    };
                    let val = cur_msg.get_field(&fd);
                    let Some(list) = val.as_list() else {
                        return Ok(None);
                    };
                    Ok(list.get(u_idx).cloned())
                }
                Some(CanonicalSubscript::MapKey(k)) => {
                    let val = cur_msg.get_field(&fd);
                    let Some(map) = val.as_map() else {
                        return Ok(None);
                    };
                    Ok(map.get(k.as_buffa()).cloned())
                }
            };
        }

        // Intermediate step: must resolve to a nested DynamicMessage.
        match &step.subscript {
            None => {
                if !cur_msg.has_field(&fd) {
                    return Ok(None);
                }
                let next = match cur_msg.get_field(&fd) {
                    std::borrow::Cow::Borrowed(BuffaValue::Message(m)) => m.clone(),
                    std::borrow::Cow::Owned(BuffaValue::Message(m)) => m,
                    _ => return Ok(None),
                };
                owned_holder = Some(next);
                cur_msg = owned_holder.as_ref().expect("just set");
            }
            Some(CanonicalSubscript::Index(i)) => {
                let Ok(u_idx) = usize::try_from(*i) else {
                    return Ok(None);
                };
                let val = cur_msg.get_field(&fd);
                let Some(list) = val.as_list() else {
                    return Ok(None);
                };
                let Some(BuffaValue::Message(m)) = list.get(u_idx) else {
                    return Ok(None);
                };
                owned_holder = Some(m.clone());
                cur_msg = owned_holder.as_ref().expect("just set");
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                let val = cur_msg.get_field(&fd);
                let Some(map) = val.as_map() else {
                    return Ok(None);
                };
                let Some(BuffaValue::Message(m)) = map.get(k.as_buffa()) else {
                    return Ok(None);
                };
                owned_holder = Some(m.clone());
                cur_msg = owned_holder.as_ref().expect("just set");
            }
        }
    }
    Ok(None)
}

/// Read the current value (`self`) at `path` for a CEL expression bound to `self`.
pub fn read_for_expr(
    root: &DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<(BuffaValue, Kind, bool, Option<MessageDescriptor>), PathError> {
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "expression FieldPath cannot be empty".into(),
        ));
    }
    let mut cur_msg = root;
    let mut owned_holder: Option<DynamicMessage>;
    for (idx, step) in path.steps.iter().enumerate() {
        let desc = cur_msg.descriptor();
        let fd = desc.get_field_by_number(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();

        if is_last {
            return match &step.subscript {
                None => {
                    let map_entry = if fd.is_map() {
                        match fd.kind() {
                            Kind::Message(entry) => Some(entry),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    Ok((
                        cur_msg.get_field(&fd).into_owned(),
                        fd.kind(),
                        fd.is_list(),
                        map_entry,
                    ))
                }
                Some(CanonicalSubscript::Index(i)) => {
                    let val = cur_msg.get_field(&fd);
                    let list = val.as_list().ok_or_else(|| {
                        PathError::InvalidArgument("expected repeated list".into())
                    })?;
                    let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    })?;
                    let elem = list.get(u_idx).cloned().ok_or(PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    })?;
                    Ok((elem, fd.kind(), false, None))
                }
                Some(CanonicalSubscript::MapKey(k)) => {
                    let Kind::Message(entry) = fd.kind() else {
                        return Err(PathError::InvalidArgument("expected map field".into()));
                    };
                    let val_fd = entry
                        .get_field_by_number(2)
                        .ok_or_else(|| PathError::Descriptor("map missing value".into()))?;
                    let val_kind = val_fd.kind();
                    let cur_val = cur_msg
                        .get_field(&fd)
                        .as_map()
                        .and_then(|m| m.get(k.as_buffa()).cloned())
                        .unwrap_or_else(|| BuffaValue::default_value(&val_kind));
                    Ok((cur_val, val_kind, false, None))
                }
            };
        }

        match &step.subscript {
            None => {
                let next = if cur_msg.has_field(&fd) {
                    match cur_msg.get_field(&fd) {
                        std::borrow::Cow::Borrowed(BuffaValue::Message(m)) => m.clone(),
                        std::borrow::Cow::Owned(BuffaValue::Message(m)) => m,
                        _ => {
                            return Err(PathError::InvalidArgument(
                                "intermediate field is not a message".into(),
                            ));
                        }
                    }
                } else {
                    let Kind::Message(sub_desc) = fd.kind() else {
                        return Err(PathError::InvalidArgument(
                            "intermediate field is not a message".into(),
                        ));
                    };
                    DynamicMessage::new(sub_desc)
                };
                owned_holder = Some(next);
                cur_msg = owned_holder.as_ref().expect("just set");
            }
            Some(CanonicalSubscript::Index(i)) => {
                let val = cur_msg.get_field(&fd);
                let list = val
                    .as_list()
                    .ok_or_else(|| PathError::InvalidArgument("expected list".into()))?;
                let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                let elem = list.get(u_idx).ok_or(PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                let BuffaValue::Message(m) = elem else {
                    return Err(PathError::InvalidArgument(
                        "element is not a message".into(),
                    ));
                };
                owned_holder = Some(m.clone());
                cur_msg = owned_holder.as_ref().expect("just set");
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                let Kind::Message(entry) = fd.kind() else {
                    return Err(PathError::InvalidArgument("expected map".into()));
                };
                let val_fd = entry
                    .get_field_by_number(2)
                    .ok_or_else(|| PathError::Descriptor("map missing value".into()))?;
                let Kind::Message(sub_desc) = val_fd.kind() else {
                    return Err(PathError::InvalidArgument(
                        "map value is not a message".into(),
                    ));
                };
                let next = cur_msg
                    .get_field(&fd)
                    .as_map()
                    .and_then(|m| m.get(k.as_buffa()))
                    .and_then(|v| v.as_message().cloned())
                    .unwrap_or_else(|| DynamicMessage::new(sub_desc));
                owned_holder = Some(next);
                cur_msg = owned_holder.as_ref().expect("just set");
            }
        }
    }
    Err(PathError::InvalidArgument("empty FieldPath".into()))
}

/// Write `val` at `path`, auto-vivifying intermediate singular messages (and clearing any
/// intermediate `oneof` sibling), and rejecting out-of-range repeated indices.
pub fn write_at_path(
    root: &mut DynamicMessage,
    path: &CanonicalFieldPath,
    val: BuffaValue,
) -> Result<(), PathError> {
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "FieldPath cannot be empty".into(),
        ));
    }
    let root_desc = root.descriptor();
    let (term_fd, _map_entry, term_kind) = terminal_field_shape(&root_desc, path)?;
    let last_sub = &path
        .steps
        .last()
        .ok_or_else(|| PathError::InvalidArgument("FieldPath cannot be empty".into()))?
        .subscript;
    let omit_implicit_default = last_sub.is_none()
        && !term_fd.is_list()
        && !term_fd.is_map()
        && !field_supports_presence(&term_fd)
        && buffa_value_is_exact_default(&val, &term_kind);
    write_steps(root, &path.steps, val, omit_implicit_default)
}

fn validate_absent_implicit_default_tail(
    start_desc: &MessageDescriptor,
    tail: &[CanonicalStep],
    val: &BuffaValue,
) -> Result<bool, PathError> {
    let mut cur = start_desc.clone();
    let mut needs_vivification = false;
    for (idx, step) in tail.iter().enumerate() {
        let fd = cur.get_field_by_number(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == tail.len();
        if let Some(CanonicalSubscript::Index(i)) = &step.subscript {
            if !fd.is_list() {
                return Err(PathError::InvalidArgument("expected repeated list".into()));
            }
            return Err(PathError::IndexOutOfRange { index: *i, len: 0 });
        }
        if is_last {
            if !val.is_valid_for_field(&fd) {
                return Err(PathError::InvalidArgument(format!(
                    "invalid value {val:?} for field '{}'",
                    fd.full_name()
                )));
            }
            return Ok(needs_vivification);
        }
        if matches!(step.subscript, Some(CanonicalSubscript::MapKey(_)))
            || (step.subscript.is_none()
                && fd.containing_oneof().is_some_and(|oo| !oo.is_synthetic()))
        {
            needs_vivification = true;
        }
        cur = descend_message_descriptor(&fd, step.subscript.is_some())?;
    }
    Ok(needs_vivification)
}

fn write_steps(
    msg: &mut DynamicMessage,
    steps: &[CanonicalStep],
    val: BuffaValue,
    omit_implicit_default: bool,
) -> Result<(), PathError> {
    let desc = msg.descriptor();
    let step = &steps[0];
    let fd = desc.get_field_by_number(step.field_number).ok_or_else(|| {
        PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
    })?;

    if steps.len() == 1 {
        return match &step.subscript {
            None => {
                let clear_implicit_default = !fd.is_list()
                    && !fd.is_map()
                    && !field_supports_presence(&fd)
                    && buffa_value_is_exact_default(&val, &fd.kind());
                msg.try_set_field(&fd, val)
                    .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                if clear_implicit_default {
                    msg.clear_field(&fd);
                }
                Ok(())
            }
            Some(CanonicalSubscript::Index(i)) => {
                let slot = msg.get_field_mut(&fd);
                let Some(list) = slot.as_list_mut() else {
                    return Err(PathError::InvalidArgument("expected repeated list".into()));
                };
                let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                if u_idx >= list.len() {
                    return Err(PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    });
                }
                list[u_idx] = val;
                Ok(())
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                let slot = msg.get_field_mut(&fd);
                let Some(map) = slot.as_map_mut() else {
                    return Err(PathError::InvalidArgument("expected map field".into()));
                };
                map.insert(k.as_buffa().clone(), val);
                Ok(())
            }
        };
    }

    match &step.subscript {
        None => {
            if omit_implicit_default && !msg.has_field(&fd) {
                let next_desc = descend_message_descriptor(&fd, false)?;
                let tail_needs_vivification =
                    validate_absent_implicit_default_tail(&next_desc, &steps[1..], &val)?;
                let this_is_real_oneof = fd.containing_oneof().is_some_and(|oo| !oo.is_synthetic());
                if !this_is_real_oneof && !tail_needs_vivification {
                    return Ok(());
                }
            }
            let slot = msg.get_field_mut(&fd);
            let Some(sub_msg) = slot.as_message_mut() else {
                return Err(PathError::InvalidArgument(
                    "intermediate field is not a message".into(),
                ));
            };
            write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
        }
        Some(CanonicalSubscript::Index(i)) => {
            let slot = msg.get_field_mut(&fd);
            let Some(list) = slot.as_list_mut() else {
                return Err(PathError::InvalidArgument("expected repeated list".into()));
            };
            let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                index: *i,
                len: list.len(),
            })?;
            let Some(item) = list.get_mut(u_idx) else {
                return Err(PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                });
            };
            let Some(sub_msg) = item.as_message_mut() else {
                return Err(PathError::InvalidArgument(
                    "repeated element is not a message".into(),
                ));
            };
            write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
        }
        Some(CanonicalSubscript::MapKey(k)) => {
            let Kind::Message(entry) = fd.kind() else {
                return Err(PathError::InvalidArgument("expected map".into()));
            };
            let vf = entry
                .get_field_by_number(2)
                .ok_or_else(|| PathError::Descriptor("map missing value".into()))?;
            let Kind::Message(sub_desc) = vf.kind() else {
                return Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                ));
            };
            let slot = msg.get_field_mut(&fd);
            let Some(map) = slot.as_map_mut() else {
                return Err(PathError::InvalidArgument("expected map".into()));
            };
            let entry_val = map
                .entry(k.as_buffa().clone())
                .or_insert_with(|| BuffaValue::Message(DynamicMessage::new(sub_desc)));
            let Some(sub_msg) = entry_val.as_message_mut() else {
                return Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                ));
            };
            write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
        }
    }
}

/// Remove/clear at `path`, rejecting out-of-range repeated indices.
pub fn remove_at_path(
    root: &mut DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<(), PathError> {
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "FieldPath cannot be empty".into(),
        ));
    }
    remove_steps(root, &path.steps)
}

fn remove_steps(msg: &mut DynamicMessage, steps: &[CanonicalStep]) -> Result<(), PathError> {
    let desc = msg.descriptor();
    let step = &steps[0];
    let fd = desc.get_field_by_number(step.field_number).ok_or_else(|| {
        PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
    })?;

    if steps.len() == 1 {
        return match &step.subscript {
            None => {
                if fd.containing_oneof().is_some() && !msg.has_field(&fd) {
                    return Ok(());
                }
                msg.clear_field(&fd);
                Ok(())
            }
            Some(CanonicalSubscript::Index(i)) => {
                let len = msg
                    .fields()
                    .find(|(f, _)| f.number() == fd.number())
                    .and_then(|(_, v)| v.as_list())
                    .map(|l| l.len())
                    .unwrap_or(0);
                let u_idx = usize::try_from(*i)
                    .map_err(|_| PathError::IndexOutOfRange { index: *i, len })?;
                if u_idx >= len {
                    return Err(PathError::IndexOutOfRange { index: *i, len });
                }
                let slot = msg.get_field_mut(&fd);
                let list = slot.as_list_mut().expect("checked list");
                list.remove(u_idx);
                Ok(())
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                if !msg.has_field(&fd) {
                    return Ok(());
                }
                let slot = msg.get_field_mut(&fd);
                if let Some(map) = slot.as_map_mut() {
                    map.remove(k.as_buffa());
                }
                Ok(())
            }
        };
    }

    if !msg.has_field(&fd) {
        if let Some(CanonicalSubscript::Index(i)) = &step.subscript {
            return Err(PathError::IndexOutOfRange { index: *i, len: 0 });
        }
        return Ok(());
    }

    match &step.subscript {
        None => {
            let slot = msg.get_field_mut(&fd);
            if let Some(sub) = slot.as_message_mut() {
                remove_steps(sub, &steps[1..])?;
            }
            Ok(())
        }
        Some(CanonicalSubscript::Index(i)) => {
            let len = msg.get_field(&fd).as_list().map(|l| l.len()).unwrap_or(0);
            let u_idx =
                usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange { index: *i, len })?;
            if u_idx >= len {
                return Err(PathError::IndexOutOfRange { index: *i, len });
            }
            let slot = msg.get_field_mut(&fd);
            let list = slot.as_list_mut().expect("checked list");
            if let Some(sub) = list[u_idx].as_message_mut() {
                remove_steps(sub, &steps[1..])?;
            }
            Ok(())
        }
        Some(CanonicalSubscript::MapKey(k)) => {
            let slot = msg.get_field_mut(&fd);
            if let Some(map) = slot.as_map_mut()
                && let Some(val) = map.get_mut(k.as_buffa())
                && let Some(sub) = val.as_message_mut()
            {
                remove_steps(sub, &steps[1..])?;
            }
            Ok(())
        }
    }
}

/// Project `root` to the union of `paths` (a field mask), preserving original
/// repeated-element indices via default placeholders for `0..max_selected_index`.
pub fn project_message(
    root: &DynamicMessage,
    paths: &[CanonicalFieldPath],
) -> Result<Option<DynamicMessage>, PathError> {
    let root_desc = root.descriptor();
    let schema_name = root_desc.full_name();
    let matching: Vec<&CanonicalFieldPath> = paths
        .iter()
        .filter(|p| p.schema_full_name == schema_name)
        .collect();
    if matching.is_empty() {
        return Ok(None);
    }
    if matching.iter().any(|p| p.steps.is_empty()) {
        return Ok(Some(root.clone()));
    }

    let step_slices: Vec<&[CanonicalStep]> = matching.iter().map(|p| p.steps.as_slice()).collect();
    let mut out = DynamicMessage::new(root.descriptor());
    let any_copied = project_steps(root, &mut out, &step_slices)?;
    if any_copied { Ok(Some(out)) } else { Ok(None) }
}

fn project_steps(
    src: &DynamicMessage,
    dst: &mut DynamicMessage,
    paths: &[&[CanonicalStep]],
) -> Result<bool, PathError> {
    let desc = src.descriptor();
    let mut by_field: BTreeMap<u32, Vec<&[CanonicalStep]>> = BTreeMap::new();
    for p in paths {
        if !p.is_empty() {
            by_field.entry(p[0].field_number).or_default().push(p);
        }
    }

    let mut copied_any = false;
    for (fnum, group) in by_field {
        let fd = desc.get_field_by_number(fnum).ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "unknown field #{fnum} on '{}' during projection",
                desc.full_name()
            ))
        })?;
        if !dynamic_has_field(src, &fd) {
            continue;
        }
        // If any path ends at this field without subscript, copy the whole field.
        if group
            .iter()
            .any(|p| p.len() == 1 && p[0].subscript.is_none())
        {
            let val = src.get_field(&fd).into_owned();
            dst.try_set_field(&fd, val)
                .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
            copied_any = true;
            continue;
        }

        if fd.is_list() {
            let src_val = src.get_field(&fd);
            let Some(src_list) = src_val.as_list() else {
                continue;
            };
            let mut by_idx: BTreeMap<usize, Vec<&[CanonicalStep]>> = BTreeMap::new();
            for p in &group {
                if let Some(CanonicalSubscript::Index(i)) = p[0].subscript
                    && let Ok(u_idx) = usize::try_from(i)
                    && u_idx < src_list.len()
                {
                    by_idx.entry(u_idx).or_default().push(&p[1..]);
                }
            }
            if by_idx.is_empty() {
                continue;
            }
            let mut projected_elems: BTreeMap<usize, BuffaValue> = BTreeMap::new();
            for (i, sub_paths) in by_idx {
                let item = &src_list[i];
                if sub_paths.iter().any(|sp| sp.is_empty()) {
                    projected_elems.insert(i, item.clone());
                } else if let BuffaValue::Message(sub_src) = item {
                    let mut sub_dst = DynamicMessage::new(sub_src.descriptor());
                    if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                        projected_elems.insert(i, BuffaValue::Message(sub_dst));
                    }
                } else {
                    projected_elems.insert(i, item.clone());
                }
            }
            if projected_elems.is_empty() {
                continue;
            }
            let max_idx = *projected_elems.keys().next_back().expect("non-empty");
            let elem_kind = fd.kind();
            let mut out_list = Vec::with_capacity(max_idx + 1);
            for i in 0..=max_idx {
                out_list.push(
                    projected_elems
                        .remove(&i)
                        .unwrap_or_else(|| BuffaValue::default_value(&elem_kind)),
                );
            }
            dst.try_set_field(&fd, BuffaValue::List(out_list))
                .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
            copied_any = true;
        } else if fd.is_map() {
            let src_val = src.get_field(&fd);
            let Some(src_map) = src_val.as_map() else {
                continue;
            };
            let mut by_key: BTreeMap<CanonicalMapKey, Vec<&[CanonicalStep]>> = BTreeMap::new();
            for p in &group {
                if let Some(CanonicalSubscript::MapKey(k)) = &p[0].subscript
                    && src_map.contains_key(k.as_buffa())
                {
                    by_key.entry(k.clone()).or_default().push(&p[1..]);
                }
            }
            if by_key.is_empty() {
                continue;
            }
            let mut out_map = HashMap::new();
            for (k, sub_paths) in by_key {
                let v = &src_map[k.as_buffa()];
                if sub_paths.iter().any(|sp| sp.is_empty()) {
                    out_map.insert(k.0, v.clone());
                } else if let BuffaValue::Message(sub_src) = v {
                    let mut sub_dst = DynamicMessage::new(sub_src.descriptor());
                    if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                        out_map.insert(k.0, BuffaValue::Message(sub_dst));
                    }
                } else {
                    out_map.insert(k.0, v.clone());
                }
            }
            if !out_map.is_empty() {
                dst.try_set_field(&fd, BuffaValue::Map(out_map))
                    .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                copied_any = true;
            }
        } else if let Kind::Message(sub_desc) = fd.kind() {
            let src_val = src.get_field(&fd);
            let Some(sub_src) = src_val.as_message() else {
                continue;
            };
            let sub_paths: Vec<&[CanonicalStep]> = group.iter().map(|p| &p[1..]).collect();
            let mut sub_dst = DynamicMessage::new(sub_desc);
            if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                dst.try_set_field(&fd, BuffaValue::Message(sub_dst))
                    .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                copied_any = true;
            }
        }
    }
    Ok(copied_any)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn schema_digest_index_shadowing_removal_uniqueness_and_sync_from() {
        let mut empty = SchemaDigestIndex::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.shared_map().is_none());

        let shared_a = Bytes::from_static(b"shared-a-bytes");
        let shared_b = Bytes::from_static(b"shared-b-bytes");
        let mut shared_map: HashMap<Box<str>, Bytes> = HashMap::new();
        shared_map.insert("pkg.A".into(), shared_a.clone());
        shared_map.insert("pkg.B".into(), shared_b.clone());
        let shared = Arc::new(shared_map);

        let mut idx = SchemaDigestIndex::from_shared(Arc::clone(&shared));
        assert!(!idx.is_empty());
        assert_eq!(idx.len(), 2);
        assert!(Arc::ptr_eq(idx.shared_map().unwrap(), &shared));
        assert_eq!(idx.get("pkg.A"), Some(b"shared-a-bytes".as_slice()));
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), shared_a.as_ptr());

        // Shadow shared key "pkg.A" with distinct bytes -> no duplicate key or length inflation.
        let override_a = Bytes::from_static(b"override-a-bytes");
        idx.insert("pkg.A", override_a.clone());
        assert_eq!(idx.len(), 2);
        assert!(idx.contains_key("pkg.A"));
        assert_eq!(idx.get("pkg.A"), Some(b"override-a-bytes".as_slice()));

        // Insert a non-shared key "pkg.C" -> len becomes 3.
        let extra_c = Bytes::from_static(b"extra-c-bytes");
        idx.insert("pkg.C", extra_c.clone());
        assert_eq!(idx.len(), 3);
        assert!(idx.contains_key("pkg.C"));

        let mut seen_keys = HashSet::new();
        let mut iter_map = HashMap::new();
        for (k, v) in idx.iter() {
            assert!(seen_keys.insert(k.to_string()), "duplicate iter() key {k}");
            iter_map.insert(k.to_string(), v.to_vec());
        }
        assert_eq!(iter_map.len(), 3);
        assert_eq!(iter_map["pkg.A"], b"override-a-bytes");
        assert_eq!(iter_map["pkg.B"], b"shared-b-bytes");
        assert_eq!(iter_map["pkg.C"], b"extra-c-bytes");

        let mut seen_byte_keys = HashSet::new();
        let mut iter_bytes_map = HashMap::new();
        for (k, v) in idx.iter_bytes() {
            assert!(
                seen_byte_keys.insert(k.to_string()),
                "duplicate iter_bytes() key {k}"
            );
            iter_bytes_map.insert(k.to_string(), v.clone());
        }
        assert_eq!(iter_bytes_map.len(), 3);
        assert_eq!(iter_bytes_map["pkg.A"], override_a);
        assert_eq!(iter_bytes_map["pkg.B"].as_ptr(), shared_b.as_ptr());
        assert_eq!(iter_bytes_map["pkg.C"].as_ptr(), extra_c.as_ptr());

        // Re-inserting bytes identical to `shared` removes the override and restores shared ptr.
        idx.insert("pkg.A", Bytes::from_static(b"shared-a-bytes"));
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), shared_a.as_ptr());
        assert!(idx.overrides.len() == 1 && idx.overrides.contains_key("pkg.C"));

        // Re-shadow "pkg.A", keep local-only "pkg.LocalOnly", then sync_from(other):
        // - `other` wins on "pkg.A" (shared) and "pkg.D" (other override)
        // - "pkg.B" is dropped because `other`'s shared map no longer has it
        // - "pkg.LocalOnly" survives because `other` does not contain it
        idx.insert("pkg.A", Bytes::from_static(b"local-shadow-a"));
        idx.insert("pkg.LocalOnly", Bytes::from_static(b"local-only"));
        idx.overrides.remove("pkg.C");

        let mut other_shared_map: HashMap<Box<str>, Bytes> = HashMap::new();
        let other_a = Bytes::from_static(b"other-shared-a");
        other_shared_map.insert("pkg.A".into(), other_a.clone());
        let mut other = SchemaDigestIndex::from_shared(Arc::new(other_shared_map));
        other.insert("pkg.D", Bytes::from_static(b"other-override-d"));

        idx.sync_from(&other);
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.get("pkg.A"), Some(b"other-shared-a".as_slice()));
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), other_a.as_ptr());
        assert!(!idx.contains_key("pkg.B"));
        assert_eq!(idx.get("pkg.D"), Some(b"other-override-d".as_slice()));
        assert_eq!(idx.get("pkg.LocalOnly"), Some(b"local-only".as_slice()));

        // Empty-overrides fast path in sync_from.
        empty.sync_from(&other);
        assert_eq!(empty.len(), 2);
        assert_eq!(empty.get("pkg.A"), Some(b"other-shared-a".as_slice()));
        assert_eq!(empty.get("pkg.D"), Some(b"other-override-d".as_slice()));
    }
}
