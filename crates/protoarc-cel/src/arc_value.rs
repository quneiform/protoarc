//! Lazy, zero-materialization CEL integration over [`ProtoArc`], reusable compiled
//! [`CelProgram`]s, root-level [`CelEvalCache`], and structural `tree_hash` / `changed_paths`
//! host functions.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind, MessageDescriptor, MessageIndex, ScalarType,
    SingularKind,
};
use cel_core::types::{CelType, FunctionDecl, OverloadDecl};
use cel_core::{
    EnumValue as CelEnumValue, Env, EvalError, EvalErrorKind, MapActivation, MapKey as CelMapKey,
    MessageValue, Program, Value as CelValue, ValueMap as CelValueMap,
};
use protoarc_tree::{FieldValue, MapKey, NodeRef, ProtoArc, ProtoNode, Scalar, TreeHash};
use protoarc_wire::any::strip_type_url_prefix;
use protoarc_wire::descriptor_path::field_supports_presence;
use protoarc_wire::from_wire;

use crate::CelError;
use crate::bridge::{BuffaProtoRegistry, checked_expr_to_ast, is_wrapper_type};
use crate::expr as cel_pb;

const CACHE_SHARDS: usize = 16;

/// `cel_core::MessageValue` backed directly by an immutable [`ProtoArc`] tree.
///
/// Cloning is `O(1)` (`Arc::clone`), message equality uses `Arc::ptr_eq` with cached
/// `TreeHash` fallback, and field reads only inspect touched nodes without hydrating
/// or materializing untouched subtrees or `DynamicMessage` structs.
#[derive(Clone, Debug)]
pub struct ProtoArcMessageValue {
    arc: ProtoArc,
    pool: Arc<DescriptorPool>,
    msg_idx: MessageIndex,
    full_name: String,
    strict_stubs: bool,
}

impl ProtoArcMessageValue {
    pub fn new(arc: ProtoArc, pool: Arc<DescriptorPool>, msg_idx: MessageIndex) -> Self {
        let full_name = pool.message(msg_idx).full_name().to_string();
        Self {
            arc,
            pool,
            msg_idx,
            full_name,
            strict_stubs: false,
        }
    }

    pub fn from_node(
        node: Arc<ProtoNode>,
        pool: Arc<DescriptorPool>,
        msg_idx: MessageIndex,
    ) -> Self {
        Self::new(ProtoArc::from_node(node), pool, msg_idx)
    }

    pub fn empty(pool: Arc<DescriptorPool>, msg_idx: MessageIndex) -> Self {
        Self::new(
            ProtoArc::empty(protoarc_tree::RedactionMode::None),
            pool,
            msg_idx,
        )
    }

    /// Enable strict witness-completeness mode (recommended for zkVM guests).
    ///
    /// When enabled, `has(msg.field)` rejects redacted `FieldValue::Stub(_)` and unhydrated
    /// `Cold*` fields with an evaluation error instead of reporting `true`, and this policy
    /// propagates to nested message values accessed through this root.
    pub fn with_strict_stubs(mut self, strict: bool) -> Self {
        self.strict_stubs = strict;
        self
    }

    pub fn strict_stubs(&self) -> bool {
        self.strict_stubs
    }

    pub fn proto_arc(&self) -> &ProtoArc {
        &self.arc
    }

    pub fn pool(&self) -> &Arc<DescriptorPool> {
        &self.pool
    }

    pub fn message_index(&self) -> MessageIndex {
        self.msg_idx
    }

    pub fn descriptor(&self) -> &MessageDescriptor {
        self.pool.message(self.msg_idx)
    }

    pub fn tree_hash(&self) -> TreeHash {
        self.arc.tree_hash()
    }

    pub fn try_tree_hash(&self) -> Result<TreeHash, protoarc_tree::ArcError> {
        self.arc.try_tree_hash()
    }

    pub fn into_cel_value(self) -> CelValue {
        CelValue::Message(Box::new(self))
    }
}

impl MessageValue for ProtoArcMessageValue {
    fn type_name(&self) -> &str {
        &self.full_name
    }

    fn eq_message(&self, other: &dyn MessageValue) -> bool {
        let Some(other_pm) = other.as_any().downcast_ref::<ProtoArcMessageValue>() else {
            return false;
        };
        if self.full_name != other_pm.full_name
            || self.arc.root().mode() != other_pm.arc.root().mode()
            || self.arc.root().chunk_config() != other_pm.arc.root().chunk_config()
        {
            return false;
        }
        if self.arc.ptr_eq(&other_pm.arc) {
            return true;
        }
        match (self.arc.try_tree_hash(), other_pm.arc.try_tree_hash()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn clone_boxed(&self) -> Box<dyn MessageValue> {
        Box::new(self.clone())
    }

    fn is_default(&self) -> Option<bool> {
        let root = self.arc.root();
        Some(root.fields().is_empty() && root.unknown().is_empty())
    }
}

fn field_value_is_exact_default(val: &FieldValue) -> bool {
    match val {
        FieldValue::Scalar(s) => s.is_default(),
        FieldValue::Bytes(b) => b.is_empty(),
        FieldValue::String(s) => s.is_empty(),
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::ColdRepeated(cold) => cold.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        FieldValue::ColdBytes(_)
        | FieldValue::ColdString(_)
        | FieldValue::Message(_)
        | FieldValue::Stub(_) => false,
        _ => false,
    }
}

pub(crate) fn protoarc_has_field(
    pm: &ProtoArcMessageValue,
    field: &str,
) -> Result<bool, EvalError> {
    let desc = pm.descriptor();
    let Some(fd) = desc.field_by_name(field) else {
        return Err(EvalError::new(
            EvalErrorKind::FieldNotFound,
            format!("no such field '{}' on '{}'", field, desc.full_name()),
        ));
    };
    let Some(val) = pm.arc.root().fields().get(&fd.number()) else {
        return Ok(false);
    };
    if pm.strict_stubs {
        match val {
            FieldValue::Stub(_) => {
                return Err(EvalError::invalid_argument(
                    "redacted protoarc stub cannot be inspected in strict CEL mode",
                ));
            }
            FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_)
            | FieldValue::ColdRepeated(_)
            | FieldValue::Message(NodeRef::Cold(_)) => {
                return Err(EvalError::invalid_argument(
                    "cold protoarc value cannot be inspected in strict CEL mode",
                ));
            }
            _ => {}
        }
    }
    let is_container = matches!(fd.kind(), FieldKind::List(_) | FieldKind::Map { .. });
    if field_supports_presence(fd) || is_container {
        Ok(match val {
            FieldValue::Repeated(items) => !items.is_empty(),
            FieldValue::ColdRepeated(cold) => !cold.is_empty(),
            FieldValue::Map(entries) => !entries.is_empty(),
            FieldValue::Stub(_) => true,
            _ => true,
        })
    } else {
        Ok(!field_value_is_exact_default(val))
    }
}

fn default_cel_for_kind(
    kind: SingularKind,
    strong_enums: bool,
    pool: &Arc<DescriptorPool>,
) -> CelValue {
    match kind {
        SingularKind::Scalar(ScalarType::Bool) => CelValue::Bool(false),
        SingularKind::Scalar(
            ScalarType::Int32
            | ScalarType::Sint32
            | ScalarType::Sfixed32
            | ScalarType::Int64
            | ScalarType::Sint64
            | ScalarType::Sfixed64,
        ) => CelValue::Int(0),
        SingularKind::Scalar(
            ScalarType::Uint32 | ScalarType::Fixed32 | ScalarType::Uint64 | ScalarType::Fixed64,
        ) => CelValue::UInt(0),
        SingularKind::Scalar(ScalarType::Float | ScalarType::Double) => CelValue::Double(0.0),
        SingularKind::Scalar(ScalarType::String) => CelValue::String(Arc::from("")),
        SingularKind::Scalar(ScalarType::Bytes) => CelValue::Bytes(Arc::from(&[][..])),
        SingularKind::Enum(eidx) => {
            if strong_enums {
                CelValue::Enum(CelEnumValue::new(pool.enumeration(eidx).full_name(), 0))
            } else {
                CelValue::Int(0)
            }
        }
        SingularKind::Message(sub_idx) => {
            let full = pool.message(sub_idx).full_name();
            if full == "google.protobuf.Timestamp"
                || full == "google.protobuf.Duration"
                || full == "google.protobuf.Any"
                || is_wrapper_type(full)
            {
                CelValue::Null
            } else {
                ProtoArcMessageValue::empty(Arc::clone(pool), sub_idx).into_cel_value()
            }
        }
    }
}

fn node_scalar(node: &ProtoNode, field_num: u32) -> Option<Scalar> {
    match node.fields().get(&field_num)? {
        FieldValue::Scalar(s) => Some(*s),
        _ => None,
    }
}

fn wrap_proto_wkt_or_arc(
    node: Arc<ProtoNode>,
    sub_idx: MessageIndex,
    pool: &Arc<DescriptorPool>,
    strict_stubs: bool,
) -> Result<CelValue, CelError> {
    let full = pool.message(sub_idx).full_name();
    Ok(match full {
        "google.protobuf.Timestamp" => {
            let seconds = match node_scalar(&node, 1) {
                Some(Scalar::Int64(s)) => s,
                _ => 0,
            };
            let nanos = match node_scalar(&node, 2) {
                Some(Scalar::Int32(n)) => n,
                _ => 0,
            };
            CelValue::timestamp(seconds, nanos)
        }
        "google.protobuf.Duration" => {
            let seconds = match node_scalar(&node, 1) {
                Some(Scalar::Int64(s)) => s,
                _ => 0,
            };
            let nanos = match node_scalar(&node, 2) {
                Some(Scalar::Int32(n)) => n,
                _ => 0,
            };
            CelValue::duration(seconds, nanos)
        }
        "google.protobuf.BoolValue" => {
            CelValue::Bool(matches!(node_scalar(&node, 1), Some(Scalar::Bool(true))))
        }
        "google.protobuf.Int32Value" => CelValue::Int(match node_scalar(&node, 1) {
            Some(Scalar::Int32(v)) => v as i64,
            _ => 0,
        }),
        "google.protobuf.Int64Value" => CelValue::Int(match node_scalar(&node, 1) {
            Some(Scalar::Int64(v)) => v,
            _ => 0,
        }),
        "google.protobuf.UInt32Value" => CelValue::UInt(match node_scalar(&node, 1) {
            Some(Scalar::Uint32(v)) => v as u64,
            _ => 0,
        }),
        "google.protobuf.UInt64Value" => CelValue::UInt(match node_scalar(&node, 1) {
            Some(Scalar::Uint64(v)) => v,
            _ => 0,
        }),
        "google.protobuf.FloatValue" => CelValue::Double(match node_scalar(&node, 1) {
            Some(Scalar::Float(v)) => v as f64,
            _ => 0.0,
        }),
        "google.protobuf.DoubleValue" => CelValue::Double(match node_scalar(&node, 1) {
            Some(Scalar::Double(v)) => v,
            _ => 0.0,
        }),
        "google.protobuf.StringValue" => CelValue::String(match node.fields().get(&1) {
            Some(FieldValue::String(s)) => Arc::clone(s),
            _ => Arc::from(""),
        }),
        "google.protobuf.BytesValue" => CelValue::Bytes(match node.fields().get(&1) {
            Some(FieldValue::Bytes(b)) => Arc::from(b.as_ref()),
            _ => Arc::from(&[][..]),
        }),
        "google.protobuf.Any" => {
            let type_url = match node.fields().get(&1) {
                Some(FieldValue::String(s)) => s.as_ref(),
                _ => "",
            };
            let value = match node.fields().get(&2) {
                Some(FieldValue::Bytes(b)) => b.as_ref(),
                _ => &[][..],
            };
            if type_url.is_empty() && value.is_empty() {
                return Ok(
                    ProtoArcMessageValue::from_node(node, Arc::clone(pool), sub_idx)
                        .with_strict_stubs(strict_stubs)
                        .into_cel_value(),
                );
            }
            let inner_name = strip_type_url_prefix(type_url)?;
            let inner_idx = pool.message_index(inner_name).ok_or_else(|| {
                CelError::Descriptor(format!(
                    "unknown schema '{inner_name}' in google.protobuf.Any"
                ))
            })?;
            let inner_desc = pool.message(inner_idx);
            let inner_arc = from_wire(pool, inner_desc, value, node.mode())
                .map_err(|e| CelError::Decode(format!("Any decode '{inner_name}': {e}")))?;
            return wrap_proto_wkt_or_arc(
                Arc::clone(inner_arc.root()),
                inner_idx,
                pool,
                strict_stubs,
            );
        }
        _ => ProtoArcMessageValue::from_node(node, Arc::clone(pool), sub_idx)
            .with_strict_stubs(strict_stubs)
            .into_cel_value(),
    })
}

fn singular_field_to_cel(
    val: &FieldValue,
    kind: SingularKind,
    strong_enums: bool,
    pool: &Arc<DescriptorPool>,
    strict_stubs: bool,
) -> Result<CelValue, CelError> {
    match val {
        FieldValue::Scalar(s) => Ok(match s {
            Scalar::Bool(b) => CelValue::Bool(*b),
            Scalar::Int32(v) => CelValue::Int(*v as i64),
            Scalar::Int64(v) => CelValue::Int(*v),
            Scalar::Uint32(v) => CelValue::UInt(*v as u64),
            Scalar::Uint64(v) => CelValue::UInt(*v),
            Scalar::Float(v) => CelValue::Double(*v as f64),
            Scalar::Double(v) => CelValue::Double(*v),
            Scalar::Enum(n) => {
                if strong_enums && let SingularKind::Enum(eidx) = kind {
                    let ed = pool.enumeration(eidx);
                    if ed.full_name() == "google.protobuf.NullValue" {
                        CelValue::Null
                    } else {
                        CelValue::Enum(CelEnumValue::new(ed.full_name(), *n))
                    }
                } else {
                    CelValue::Int(*n as i64)
                }
            }
            _ => {
                return Err(CelError::Unsupported("unsupported scalar variant".into()));
            }
        }),
        FieldValue::Bytes(b) => Ok(CelValue::Bytes(Arc::from(b.as_ref()))),
        FieldValue::String(s) => Ok(CelValue::String(Arc::clone(s))),
        FieldValue::Message(NodeRef::Hot(child)) => {
            let SingularKind::Message(sub_idx) = kind else {
                return Err(CelError::Descriptor(
                    "message field value does not have message descriptor".into(),
                ));
            };
            wrap_proto_wkt_or_arc(Arc::clone(child), sub_idx, pool, strict_stubs)
        }
        FieldValue::ColdBytes(_)
        | FieldValue::ColdString(_)
        | FieldValue::ColdRepeated(_)
        | FieldValue::Message(NodeRef::Cold(_)) => Err(CelError::InvalidArgument(
            "cold protoarc value requires hydration".into(),
        )),
        FieldValue::Stub(_) => Err(CelError::InvalidArgument(
            "redacted protoarc stub cannot be materialized in CEL".into(),
        )),
        FieldValue::Repeated(_) | FieldValue::Map(_) => Err(CelError::InvalidArgument(
            "unexpected nested aggregate inside protobuf field".into(),
        )),
        _ => Err(CelError::Unsupported(
            "unsupported field value variant".into(),
        )),
    }
}

fn field_value_to_cel(
    val: &FieldValue,
    fd: &FieldDescriptor,
    strong_enums: bool,
    pool: &Arc<DescriptorPool>,
    strict_stubs: bool,
) -> Result<CelValue, CelError> {
    match val {
        FieldValue::Repeated(items) => {
            let FieldKind::List(elem_kind) = fd.kind() else {
                return Err(CelError::Descriptor(format!(
                    "repeated field '{}' missing list kind",
                    fd.name()
                )));
            };
            let elems = items
                .iter()
                .map(|item| {
                    singular_field_to_cel(item, elem_kind, strong_enums, pool, strict_stubs)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CelValue::List(Arc::from(elems)))
        }
        FieldValue::Map(map) => {
            let FieldKind::Map {
                value: val_kind, ..
            } = fd.kind()
            else {
                return Err(CelError::Descriptor(format!(
                    "map field '{}' missing map kind",
                    fd.name()
                )));
            };
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map.iter() {
                let ck = match k {
                    MapKey::Bool(b) => CelMapKey::Bool(*b),
                    MapKey::Int(i) => CelMapKey::Int(*i),
                    MapKey::Uint(u) => CelMapKey::UInt(*u),
                    MapKey::String(s) => CelMapKey::String(Arc::from(s.as_str())),
                    _ => {
                        return Err(CelError::Unsupported("unsupported map key kind".into()));
                    }
                };
                pairs.push((
                    ck,
                    singular_field_to_cel(v, val_kind, strong_enums, pool, strict_stubs)?,
                ));
            }
            Ok(CelValue::Map(Arc::new(CelValueMap::from_entries(pairs))))
        }
        other => {
            let sk = match fd.kind() {
                FieldKind::Singular(sk) | FieldKind::List(sk) => sk,
                FieldKind::Map { .. } => {
                    return Err(CelError::Descriptor(format!(
                        "field '{}' expected singular kind",
                        fd.name()
                    )));
                }
            };
            singular_field_to_cel(other, sk, strong_enums, pool, strict_stubs)
        }
    }
}

pub(crate) fn protoarc_field_access(
    pm: &ProtoArcMessageValue,
    field: &str,
    optional: bool,
    strong_enums: bool,
    pool: &Arc<DescriptorPool>,
) -> CelValue {
    let desc = pm.descriptor();
    let Some(fd) = desc.field_by_name(field) else {
        return CelValue::error(EvalError::new(
            EvalErrorKind::FieldNotFound,
            format!("no such field '{}' on '{}'", field, desc.full_name()),
        ));
    };
    let present = match protoarc_has_field(pm, field) {
        Ok(p) => p,
        Err(e) => return CelValue::error(e),
    };
    if optional && !present {
        return CelValue::optional_none();
    }
    let val = match pm.arc.root().fields().get(&fd.number()) {
        Some(fv) => match field_value_to_cel(fv, fd, strong_enums, pool, pm.strict_stubs) {
            Ok(v) => v,
            Err(e) => {
                return CelValue::error(EvalError::new(
                    EvalErrorKind::InvalidArgument,
                    e.to_string(),
                ));
            }
        },
        None => match fd.kind() {
            FieldKind::Map { .. } => CelValue::Map(Arc::new(CelValueMap::from_entries(Vec::new()))),
            FieldKind::List(_) => CelValue::List(Arc::from(Vec::<CelValue>::new())),
            FieldKind::Singular(sk) => default_cel_for_kind(sk, strong_enums, pool),
        },
    };
    if optional {
        CelValue::optional_some(val)
    } else {
        val
    }
}

fn fmt_map_key(k: &MapKey) -> String {
    match k {
        MapKey::Bool(b) => b.to_string(),
        MapKey::Int(i) => i.to_string(),
        MapKey::Uint(u) => u.to_string(),
        MapKey::String(s) => s.clone(),
        _ => "?".to_string(),
    }
}

fn diff_values(
    prefix: String,
    kind: Option<SingularKind>,
    pool: &DescriptorPool,
    a: &FieldValue,
    b: &FieldValue,
    out: &mut Vec<String>,
) -> Result<(), CelError> {
    match (a, b) {
        (FieldValue::Message(NodeRef::Hot(an)), FieldValue::Message(NodeRef::Hot(bn))) => {
            if let Some(SingularKind::Message(sub_idx)) = kind {
                diff_nodes(&prefix, pool, pool.message(sub_idx), an, bn, out)?;
            } else if !Arc::ptr_eq(an, bn) {
                let ah = an
                    .try_tree_hash()
                    .map_err(|e| CelError::InvalidArgument(e.to_string()))?;
                let bh = bn
                    .try_tree_hash()
                    .map_err(|e| CelError::InvalidArgument(e.to_string()))?;
                if ah != bh {
                    out.push(prefix);
                }
            }
        }
        (FieldValue::Repeated(ai), FieldValue::Repeated(bi)) => {
            if Arc::ptr_eq(ai, bi) {
                return Ok(());
            }
            let common = ai.len().min(bi.len());
            for i in 0..common {
                diff_values(format!("{prefix}[{i}]"), kind, pool, &ai[i], &bi[i], out)?;
            }
            for i in common..ai.len().max(bi.len()) {
                out.push(format!("{prefix}[{i}]"));
            }
        }
        (FieldValue::Map(am), FieldValue::Map(bm)) => {
            if Arc::ptr_eq(am, bm) {
                return Ok(());
            }
            let mut keys = BTreeSet::new();
            keys.extend(am.keys().cloned());
            keys.extend(bm.keys().cloned());
            for key in keys {
                let p = format!("{prefix}[{}]", fmt_map_key(&key));
                match (am.get(&key), bm.get(&key)) {
                    (Some(av), Some(bv)) => diff_values(p, kind, pool, av, bv, out)?,
                    _ => out.push(p),
                }
            }
        }
        _ if a != b => out.push(prefix),
        _ => {}
    }
    Ok(())
}

fn diff_nodes(
    prefix: &str,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    a: &Arc<ProtoNode>,
    b: &Arc<ProtoNode>,
    out: &mut Vec<String>,
) -> Result<(), CelError> {
    if Arc::ptr_eq(a, b) {
        return Ok(());
    }
    let ah = a
        .try_tree_hash()
        .map_err(|e| CelError::InvalidArgument(e.to_string()))?;
    let bh = b
        .try_tree_hash()
        .map_err(|e| CelError::InvalidArgument(e.to_string()))?;
    if ah == bh {
        return Ok(());
    }
    let mut nums = BTreeSet::new();
    nums.extend(a.fields().keys().copied());
    nums.extend(b.fields().keys().copied());
    for num in nums {
        let fd = desc.field(num);
        let name = fd
            .map(|f| f.name().to_string())
            .unwrap_or_else(|| format!("#{num}"));
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}.{name}")
        };
        let value_kind = fd.map(|f| match f.kind() {
            FieldKind::Singular(sk) | FieldKind::List(sk) => sk,
            FieldKind::Map { value, .. } => value,
        });
        match (a.fields().get(&num), b.fields().get(&num)) {
            (Some(av), Some(bv)) => diff_values(path, value_kind, pool, av, bv, out)?,
            (Some(_), None) | (None, Some(_)) => out.push(path),
            (None, None) => {}
        }
    }
    Ok(())
}

/// Compute modified field paths between two [`ProtoArcMessageValue`]s of identical message type,
/// short-circuiting unchanged subtrees via `Arc::ptr_eq` / `TreeHash` (`O(k log N)`).
pub fn diff_protoarc_paths(
    before: &ProtoArcMessageValue,
    after: &ProtoArcMessageValue,
) -> Result<Vec<String>, CelError> {
    if before.full_name != after.full_name {
        return Err(CelError::InvalidArgument(format!(
            "changed_paths type mismatch: '{}' vs '{}'",
            before.full_name, after.full_name
        )));
    }
    let mut out = Vec::new();
    diff_nodes(
        "",
        &before.pool,
        before.descriptor(),
        before.arc.root(),
        after.arc.root(),
        &mut out,
    )?;
    Ok(out)
}

/// Host function extension exposing `tree_hash(msg)` and `changed_paths(before, after)` to CEL.
pub fn protoarc_cel_extension() -> Vec<FunctionDecl> {
    let hash_decl = FunctionDecl::new("tree_hash").with_overload(
        OverloadDecl::function("protoarc_tree_hash", vec![CelType::Dyn], CelType::Bytes).with_impl(
            |args| {
                let Some(CelValue::Message(msg)) = args.first() else {
                    return CelValue::error(EvalError::invalid_argument(
                        "tree_hash expects a ProtoArc message",
                    ));
                };
                let Some(pm) = msg.as_any().downcast_ref::<ProtoArcMessageValue>() else {
                    return CelValue::error(EvalError::type_mismatch(
                        "ProtoArcMessageValue",
                        msg.type_name(),
                    ));
                };
                match pm.try_tree_hash() {
                    Ok(h) => CelValue::Bytes(Arc::from(h.as_bytes().as_slice())),
                    Err(e) => CelValue::error(EvalError::invalid_argument(e.to_string())),
                }
            },
        ),
    );

    let diff_decl = FunctionDecl::new("changed_paths").with_overload(
        OverloadDecl::function(
            "protoarc_changed_paths",
            vec![CelType::Dyn, CelType::Dyn],
            CelType::list(CelType::String),
        )
        .with_impl(|args| {
            let (Some(CelValue::Message(a)), Some(CelValue::Message(b))) =
                (args.first(), args.get(1))
            else {
                return CelValue::error(EvalError::invalid_argument(
                    "changed_paths expects two ProtoArc messages",
                ));
            };
            let (Some(pa), Some(pb)) = (
                a.as_any().downcast_ref::<ProtoArcMessageValue>(),
                b.as_any().downcast_ref::<ProtoArcMessageValue>(),
            ) else {
                return CelValue::error(EvalError::type_mismatch(
                    "ProtoArcMessageValue",
                    a.type_name(),
                ));
            };
            match diff_protoarc_paths(pa, pb) {
                Ok(paths) => {
                    let list: Vec<CelValue> = paths
                        .into_iter()
                        .map(|s| CelValue::String(Arc::from(s)))
                        .collect();
                    CelValue::List(Arc::from(list))
                }
                Err(e) => CelValue::error(EvalError::invalid_argument(e.to_string())),
            }
        }),
    );

    vec![hash_decl, diff_decl]
}

/// Build a CEL `Env` with standard library, extensions, [`protoarc_cel_extension`], and
/// [`BuffaProtoRegistry`] backed by `pool`.
pub fn protoarc_cel_env(pool: &Arc<DescriptorPool>) -> Env {
    Env::with_standard_library()
        .with_all_extensions()
        .with_extension(protoarc_cel_extension())
        .with_proto_registry(Arc::new(BuffaProtoRegistry::new(Arc::clone(pool))))
}

/// Reusable compiled CEL program avoiding per-evaluation AST conversion and `Env` setup.
#[derive(Clone)]
pub struct CelProgram {
    program: Program,
}

impl CelProgram {
    pub fn compile_source(
        source: &str,
        vars: &[(&str, CelType)],
        pool: &Arc<DescriptorPool>,
    ) -> Result<Self, CelError> {
        let mut env = protoarc_cel_env(pool);
        for (name, ty) in vars {
            env = env.with_variable(*name, ty.clone());
        }
        let ast = env
            .compile(source)
            .map_err(|e| CelError::InvalidArgument(format!("CEL compile error: {e}")))?;
        let program = env
            .program(&ast)
            .map_err(|e| CelError::InvalidArgument(format!("CEL program setup failed: {e}")))?;
        Ok(Self { program })
    }

    pub fn from_checked_expr(
        checked: &cel_pb::CheckedExpr,
        pool: &Arc<DescriptorPool>,
    ) -> Result<Self, CelError> {
        let ast = checked_expr_to_ast(checked)?;
        let env = protoarc_cel_env(pool);
        let program = env
            .program(&ast)
            .map_err(|e| CelError::InvalidArgument(format!("CEL program setup failed: {e}")))?;
        Ok(Self { program })
    }

    pub fn eval(&self, vars: &[(&str, CelValue)]) -> Result<CelValue, EvalError> {
        let mut activation = MapActivation::new();
        for (name, val) in vars {
            activation.insert(*name, val.clone());
        }
        match self.program.eval(&activation) {
            CelValue::Error(err) => Err((*err).clone()),
            other => Ok(other),
        }
    }

    /// Evaluate using a root-level transposition cache keyed by `(root_hash, expr_id)`.
    pub fn eval_cached(
        &self,
        root_hash: TreeHash,
        expr_id: u64,
        vars: &[(&str, CelValue)],
        cache: &CelEvalCache,
    ) -> Result<CelValue, EvalError> {
        if let Some(cached) = cache.get(root_hash, expr_id) {
            return cached;
        }
        let outcome = self.eval(vars);
        cache.insert(root_hash, expr_id, outcome.clone());
        outcome
    }
}

/// Statistics snapshot for [`CelEvalCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CelCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
}

impl CelCacheStats {
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

#[derive(Default)]
struct CelShard {
    map: HashMap<(TreeHash, u64), (Result<CelValue, EvalError>, u64)>,
    order: BTreeMap<u64, (TreeHash, u64)>,
    next_stamp: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl CelShard {
    fn get(&mut self, key: &(TreeHash, u64)) -> Option<Result<CelValue, EvalError>> {
        if let Some((val, prev_stamp)) = self.map.get_mut(key) {
            let old = *prev_stamp;
            self.next_stamp = self.next_stamp.saturating_add(1);
            let s = self.next_stamp;
            *prev_stamp = s;
            let res = val.clone();
            self.order.remove(&old);
            self.order.insert(s, *key);
            self.hits += 1;
            Some(res)
        } else {
            self.misses += 1;
            None
        }
    }

    fn insert(
        &mut self,
        key: (TreeHash, u64),
        val: Result<CelValue, EvalError>,
        max_entries: usize,
    ) {
        if max_entries == 0 {
            return;
        }
        if let Some((slot, prev_stamp)) = self.map.get_mut(&key) {
            let old = *prev_stamp;
            self.next_stamp = self.next_stamp.saturating_add(1);
            let s = self.next_stamp;
            *slot = val;
            *prev_stamp = s;
            self.order.remove(&old);
            self.order.insert(s, key);
            return;
        }
        while self.map.len() >= max_entries {
            let Some((&oldest_stamp, _)) = self.order.first_key_value() else {
                break;
            };
            if let Some(evicted) = self.order.remove(&oldest_stamp) {
                self.map.remove(&evicted);
                self.evictions += 1;
            }
        }
        self.next_stamp = self.next_stamp.saturating_add(1);
        let s = self.next_stamp;
        self.order.insert(s, key);
        self.map.insert(key, (val, s));
    }
}

/// 16-shard bounded-entry LRU transposition cache keyed by `(TreeHash, expr_id)` caching
/// both `Ok(CelValue)` and deterministic `Err(EvalError)`.
pub struct CelEvalCache {
    max_per_shard: usize,
    shards: [RwLock<CelShard>; CACHE_SHARDS],
}

impl CelEvalCache {
    pub fn new(max_entries: usize) -> Self {
        let max_per_shard = max_entries
            .div_ceil(CACHE_SHARDS)
            .max(usize::from(max_entries > 0));
        Self {
            max_per_shard,
            shards: std::array::from_fn(|_| RwLock::new(CelShard::default())),
        }
    }

    #[inline]
    fn shard_for(&self, root: TreeHash, expr_id: u64) -> usize {
        let b = root.as_bytes();
        ((b[0] as usize) ^ (b[1] as usize) ^ (expr_id as usize)) & (CACHE_SHARDS - 1)
    }

    pub fn get(&self, root: TreeHash, expr_id: u64) -> Option<Result<CelValue, EvalError>> {
        self.shards[self.shard_for(root, expr_id)]
            .write()
            .expect("CelEvalCache poisoned")
            .get(&(root, expr_id))
    }

    pub fn insert(&self, root: TreeHash, expr_id: u64, val: Result<CelValue, EvalError>) {
        self.shards[self.shard_for(root, expr_id)]
            .write()
            .expect("CelEvalCache poisoned")
            .insert((root, expr_id), val, self.max_per_shard);
    }

    pub fn stats(&self) -> CelCacheStats {
        let mut out = CelCacheStats::default();
        for s in &self.shards {
            let g = s.read().expect("CelEvalCache poisoned");
            out.hits += g.hits;
            out.misses += g.misses;
            out.evictions += g.evictions;
            out.entries += g.map.len();
        }
        out
    }

    pub fn clear(&self) {
        for s in &self.shards {
            *s.write().expect("CelEvalCache poisoned") = CelShard::default();
        }
    }
}
