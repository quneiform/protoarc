//! Runtime-descriptor CEL bridge over `buffa-descriptor` and `cel-core` (no `prost`).
//!
//! [`BuffaProtoRegistry`] serves `cel-core` type resolution and message construction from a
//! `buffa_descriptor::DescriptorPool`; the conversion functions move values between
//! `buffa_descriptor::Value`, `cel_core::Value` and `cel.expr.Value`, and between
//! `cel.expr.CheckedExpr` and `cel_core::Ast`.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MapKey, MapValue,
    MessageDescriptor, MessageIndex, ReflectMessage, ReflectMessageMut, ScalarType, SingularKind,
    Value as BuffaValue, ValueRef,
};
use buffa_types::google::protobuf::{
    Any as PbAny, Duration as PbDuration, NullValue, Timestamp as PbTimestamp,
};
use cel_core::types::{
    BinaryOp, CelType, CelValue as CelConstValue, ComprehensionData, Expr as CelAstExpr,
    ListElement, MapEntry, ResolvedProtoType, Spanned, SpannedExpr, StructField, UnaryOp,
};
use cel_core::{
    Ast, CheckResult, EnumValue as CelEnumValue, Env, EvalError, EvalErrorKind, MapActivation,
    MapKey as CelMapKey, MessageValue, ProtoRegistry, ProtoTypeResolver, ReferenceInfo,
    StructFieldValue, Value as CelValue, ValueMap as CelValueMap,
};
use protoarc_wire::any::{canonical_type_url, strip_type_url_prefix};
use protoarc_wire::descriptor_path::{CanonicalFieldPath, terminal_field_shape};

use crate::CelError;
use crate::arc_value::{ProtoArcMessageValue, protoarc_field_access, protoarc_has_field};
use crate::expr as cel_pb;

/// Target shape for converting `cel.expr.Value` / `cel_core::Value` into `buffa_descriptor::Value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuffaFieldShape {
    Singular(SingularKind),
    List(SingularKind),
    Map {
        key: ScalarType,
        value: SingularKind,
    },
}

impl BuffaFieldShape {
    pub fn from_descriptor(fd: &FieldDescriptor) -> Self {
        Self::from_field_kind(fd.kind())
    }

    pub fn from_field_kind(kind: FieldKind) -> Self {
        match kind {
            FieldKind::Singular(sk) => Self::Singular(sk),
            FieldKind::List(sk) => Self::List(sk),
            FieldKind::Map { key, value } => Self::Map { key, value },
        }
    }
}

/// `cel_core::MessageValue` backed by `buffa_descriptor::DynamicMessage`.
#[derive(Clone, Debug)]
pub struct BuffaMessageValue {
    pub msg: DynamicMessage,
    full_name: String,
}

impl BuffaMessageValue {
    pub fn new(msg: DynamicMessage) -> Self {
        let full_name = msg.message_descriptor().full_name().to_string();
        Self { msg, full_name }
    }

    pub fn into_dynamic(self) -> DynamicMessage {
        self.msg
    }

    pub fn dynamic(&self) -> &DynamicMessage {
        &self.msg
    }
}

impl MessageValue for BuffaMessageValue {
    fn type_name(&self) -> &str {
        &self.full_name
    }

    fn eq_message(&self, other: &dyn MessageValue) -> bool {
        let Some(other_msg) = other.as_any().downcast_ref::<BuffaMessageValue>() else {
            return false;
        };
        self.msg == other_msg.msg
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn clone_boxed(&self) -> Box<dyn MessageValue> {
        Box::new(self.clone())
    }

    fn is_default(&self) -> Option<bool> {
        let mut any_set = false;
        self.msg.for_each_set(&mut |_, _| any_set = true);
        Some(!any_set && self.msg.unknown_fields().is_empty())
    }
}

/// `cel_core::ProtoTypeResolver` and `cel_core::ProtoRegistry` over `buffa_descriptor::DescriptorPool`.
#[derive(Clone, Debug)]
pub struct BuffaProtoRegistry {
    pool: Arc<DescriptorPool>,
}

impl BuffaProtoRegistry {
    pub fn new(pool: Arc<DescriptorPool>) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &Arc<DescriptorPool> {
        &self.pool
    }

    fn scalar_to_cel_type(scalar: ScalarType) -> CelType {
        match scalar {
            ScalarType::Bool => CelType::Bool,
            ScalarType::Int32
            | ScalarType::Sint32
            | ScalarType::Sfixed32
            | ScalarType::Int64
            | ScalarType::Sint64
            | ScalarType::Sfixed64 => CelType::Int,
            ScalarType::Uint32 | ScalarType::Fixed32 | ScalarType::Uint64 | ScalarType::Fixed64 => {
                CelType::UInt
            }
            ScalarType::Float | ScalarType::Double => CelType::Double,
            ScalarType::String => CelType::String,
            ScalarType::Bytes => CelType::Bytes,
        }
    }

    fn singular_kind_to_cel_type(&self, kind: SingularKind) -> CelType {
        match kind {
            SingularKind::Scalar(s) => Self::scalar_to_cel_type(s),
            SingularKind::Message(idx) => {
                cel_core::proto_message_to_cel_type(self.pool.message(idx).full_name())
            }
            SingularKind::Enum(_) => CelType::Int,
        }
    }

    fn field_to_cel_type(&self, fd: &FieldDescriptor) -> CelType {
        match fd.kind() {
            FieldKind::Singular(sk) => self.singular_kind_to_cel_type(sk),
            FieldKind::List(sk) => CelType::list(self.singular_kind_to_cel_type(sk)),
            FieldKind::Map { key, value } => CelType::map(
                Self::scalar_to_cel_type(key),
                self.singular_kind_to_cel_type(value),
            ),
        }
    }

    fn candidate_names(parts_joined: &str, container: &str) -> Vec<String> {
        let mut out = Vec::new();
        if !container.is_empty() {
            let mut segs: Vec<&str> = container.split('.').collect();
            while !segs.is_empty() {
                out.push(format!("{}.{}", segs.join("."), parts_joined));
                segs.pop();
            }
        }
        out.push(parts_joined.to_string());
        out
    }

    fn wrap_wkt_or_dynamic(
        &self,
        msg: DynamicMessage,
        full_name: &str,
    ) -> Result<CelValue, CelError> {
        Ok(match full_name {
            "google.protobuf.Timestamp" => {
                let seconds = match msg.field_by_number(1) {
                    Some(BuffaValue::I64(s)) => *s,
                    _ => 0,
                };
                let nanos = match msg.field_by_number(2) {
                    Some(BuffaValue::I32(n)) => *n,
                    _ => 0,
                };
                CelValue::timestamp(seconds, nanos)
            }
            "google.protobuf.Duration" => {
                let seconds = match msg.field_by_number(1) {
                    Some(BuffaValue::I64(s)) => *s,
                    _ => 0,
                };
                let nanos = match msg.field_by_number(2) {
                    Some(BuffaValue::I32(n)) => *n,
                    _ => 0,
                };
                CelValue::duration(seconds, nanos)
            }
            "google.protobuf.BoolValue" => CelValue::Bool(matches!(
                msg.field_by_number(1),
                Some(BuffaValue::Bool(true))
            )),
            "google.protobuf.Int32Value" => CelValue::Int(match msg.field_by_number(1) {
                Some(BuffaValue::I32(v)) => *v as i64,
                _ => 0,
            }),
            "google.protobuf.Int64Value" => CelValue::Int(match msg.field_by_number(1) {
                Some(BuffaValue::I64(v)) => *v,
                _ => 0,
            }),
            "google.protobuf.UInt32Value" => CelValue::UInt(match msg.field_by_number(1) {
                Some(BuffaValue::U32(v)) => *v as u64,
                _ => 0,
            }),
            "google.protobuf.UInt64Value" => CelValue::UInt(match msg.field_by_number(1) {
                Some(BuffaValue::U64(v)) => *v,
                _ => 0,
            }),
            "google.protobuf.FloatValue" => CelValue::Double(match msg.field_by_number(1) {
                Some(BuffaValue::F32(v)) => *v as f64,
                _ => 0.0,
            }),
            "google.protobuf.DoubleValue" => CelValue::Double(match msg.field_by_number(1) {
                Some(BuffaValue::F64(v)) => *v,
                _ => 0.0,
            }),
            "google.protobuf.StringValue" => CelValue::String(Arc::from(
                match msg.field_by_number(1) {
                    Some(BuffaValue::String(s)) => s.as_str(),
                    _ => "",
                },
            )),
            "google.protobuf.BytesValue" => CelValue::Bytes(Arc::from(
                match msg.field_by_number(1) {
                    Some(BuffaValue::Bytes(b)) => b.as_slice(),
                    _ => &[],
                },
            )),
            "google.protobuf.Any" => {
                let md = msg.message_descriptor();
                let f1 = md.field(1).ok_or_else(|| {
                    CelError::Descriptor("google.protobuf.Any missing type_url field #1".into())
                })?;
                let f2 = md.field(2).ok_or_else(|| {
                    CelError::Descriptor("google.protobuf.Any missing value field #2".into())
                })?;
                let type_url = match msg.get(f1) {
                    ValueRef::String(s) => s.to_owned(),
                    _ => {
                        return Err(CelError::Descriptor(
                            "google.protobuf.Any missing type_url field #1".into(),
                        ));
                    }
                };
                let value = match msg.get(f2) {
                    ValueRef::Bytes(b) => b.to_vec(),
                    _ => {
                        return Err(CelError::Descriptor(
                            "google.protobuf.Any missing value field #2".into(),
                        ));
                    }
                };
                if type_url.is_empty() && value.is_empty() {
                    return Ok(CelValue::Message(Box::new(BuffaMessageValue::new(msg))));
                }
                let inner_name = strip_type_url_prefix(&type_url)?;
                let inner_idx = self.pool.message_index(inner_name).ok_or_else(|| {
                    CelError::Descriptor(format!(
                        "unknown schema '{inner_name}' in google.protobuf.Any"
                    ))
                })?;
                let inner_msg =
                    DynamicMessage::decode(Arc::clone(&self.pool), inner_idx, value.as_slice())
                        .map_err(|e| {
                            CelError::Decode(format!(
                                "failed to decode google.protobuf.Any payload '{inner_name}': {e}"
                            ))
                        })?;
                return self.wrap_wkt_or_dynamic(inner_msg, inner_name);
            }
            _ => CelValue::Message(Box::new(BuffaMessageValue::new(msg))),
        })
    }
}

impl ProtoTypeResolver for BuffaProtoRegistry {
    fn get_field_type(&self, message: &str, field: &str) -> Option<CelType> {
        let msg = self.pool.message_by_name(message)?;
        let fd = msg.field_by_name(field)?;
        Some(self.field_to_cel_type(fd))
    }

    fn has_message(&self, message: &str) -> bool {
        self.pool.message_by_name(message).is_some()
    }

    fn is_extension(&self, _message: &str, _ext_name: &str) -> bool {
        false
    }

    fn get_enum_value(&self, enum_name: &str, value_name: &str) -> Option<i32> {
        let ed = self.pool.enum_by_name(enum_name)?;
        ed.value_by_name(value_name).map(|v| v.number())
    }

    fn resolve_qualified(&self, parts: &[&str], container: &str) -> Option<ResolvedProtoType> {
        if parts.is_empty() {
            return None;
        }
        let (root_only, effective_parts) = if parts.first() == Some(&"") {
            (true, &parts[1..])
        } else {
            (false, parts)
        };
        if effective_parts.is_empty() {
            return None;
        }
        let joined = effective_parts.join(".");
        let candidates = if root_only {
            vec![joined]
        } else {
            Self::candidate_names(&joined, container)
        };
        for candidate in candidates {
            if let Some(msg) = self.pool.message_by_name(&candidate) {
                return Some(ResolvedProtoType::Message {
                    name: msg.full_name().to_string(),
                    cel_type: cel_core::proto_message_to_cel_type(msg.full_name()),
                });
            }
            if let Some(ed) = self.pool.enum_by_name(&candidate) {
                return Some(ResolvedProtoType::Enum {
                    name: ed.full_name().to_string(),
                    cel_type: CelType::enum_type(ed.full_name()),
                });
            }
        }
        if effective_parts.len() >= 2 {
            let value_name = effective_parts[effective_parts.len() - 1];
            let enum_joined = effective_parts[..effective_parts.len() - 1].join(".");
            let enum_candidates = if root_only {
                vec![enum_joined]
            } else {
                Self::candidate_names(&enum_joined, container)
            };
            for enum_name in enum_candidates {
                if let Some(value) = self.get_enum_value(&enum_name, value_name) {
                    return Some(ResolvedProtoType::EnumValue { enum_name, value });
                }
            }
        }
        None
    }

    fn resolve_message_name(&self, name: &str, container: &str) -> Option<String> {
        if let Some(stripped) = name.strip_prefix('.') {
            return self
                .pool
                .message_by_name(stripped)
                .map(|m| m.full_name().to_string());
        }
        Self::candidate_names(name, container)
            .into_iter()
            .find(|candidate| self.pool.message_by_name(candidate).is_some())
    }

    fn message_field_names(&self, message: &str) -> Option<Vec<String>> {
        let msg = self.pool.message_by_name(message)?;
        Some(msg.fields().iter().map(|f| f.name().to_string()).collect())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ProtoRegistry for BuffaProtoRegistry {
    fn construct_message(
        &self,
        type_name: &str,
        fields: &[StructFieldValue],
        _strong_enums: bool,
    ) -> CelValue {
        for f in fields {
            if let CelValue::Error(_) = &f.value {
                return f.value.clone();
            }
        }
        match type_name {
            "google.protobuf.Timestamp" => {
                let mut seconds = 0i64;
                let mut nanos = 0i32;
                for f in fields {
                    match (f.name.as_str(), &f.value) {
                        ("seconds", CelValue::Int(s)) => seconds = *s,
                        ("nanos", CelValue::Int(n)) => nanos = *n as i32,
                        _ => {}
                    }
                }
                return CelValue::timestamp(seconds, nanos);
            }
            "google.protobuf.Duration" => {
                let mut seconds = 0i64;
                let mut nanos = 0i32;
                for f in fields {
                    match (f.name.as_str(), &f.value) {
                        ("seconds", CelValue::Int(s)) => seconds = *s,
                        ("nanos", CelValue::Int(n)) => nanos = *n as i32,
                        _ => {}
                    }
                }
                return CelValue::duration(seconds, nanos);
            }
            "google.protobuf.BoolValue"
            | "google.protobuf.Int32Value"
            | "google.protobuf.Int64Value"
            | "google.protobuf.UInt32Value"
            | "google.protobuf.UInt64Value"
            | "google.protobuf.FloatValue"
            | "google.protobuf.DoubleValue"
            | "google.protobuf.StringValue"
            | "google.protobuf.BytesValue" => {
                if let Some(f) = fields.iter().find(|f| f.name == "value") {
                    return f.value.clone();
                }
                return match type_name {
                    "google.protobuf.BoolValue" => CelValue::Bool(false),
                    "google.protobuf.Int32Value" | "google.protobuf.Int64Value" => CelValue::Int(0),
                    "google.protobuf.UInt32Value" | "google.protobuf.UInt64Value" => {
                        CelValue::UInt(0)
                    }
                    "google.protobuf.FloatValue" | "google.protobuf.DoubleValue" => {
                        CelValue::Double(0.0)
                    }
                    "google.protobuf.StringValue" => CelValue::String(Arc::from("")),
                    "google.protobuf.BytesValue" => CelValue::Bytes(Arc::from(&[][..])),
                    _ => unreachable!(),
                };
            }
            _ => {}
        }

        let Some(msg_idx) = self.pool.message_index(type_name) else {
            return CelValue::error(EvalError::new(
                EvalErrorKind::InvalidArgument,
                format!("unknown message type '{type_name}'"),
            ));
        };
        let desc = self.pool.message(msg_idx);
        let mut msg = DynamicMessage::new(Arc::clone(&self.pool), msg_idx);
        for f in fields {
            let val = if f.optional {
                match &f.value {
                    CelValue::Optional(opt) => match opt.as_value() {
                        Some(inner) => inner.clone(),
                        None => continue,
                    },
                    other => other.clone(),
                }
            } else {
                f.value.clone()
            };
            let Some(fd) = desc.field_by_name(&f.name) else {
                return CelValue::error(EvalError::new(
                    EvalErrorKind::FieldNotFound,
                    format!("unknown field '{}' on '{}'", f.name, type_name),
                ));
            };
            if matches!(val, CelValue::Null)
                && let FieldKind::Singular(sk) = fd.kind()
            {
                match sk {
                    SingularKind::Enum(eidx)
                        if self.pool.enumeration(eidx).full_name()
                            == "google.protobuf.NullValue" => {}
                    SingularKind::Message(midx)
                        if self.pool.message(midx).full_name() != "google.protobuf.Value" =>
                    {
                        if fd.oneof_index().is_none() || msg.has(fd) {
                            msg.clear(fd);
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            let shape = BuffaFieldShape::from_descriptor(fd);
            match cel_to_buffa_value(&val, shape, &self.pool) {
                Ok(bv) => {
                    if let Err(e) = msg.try_set(fd, bv) {
                        return CelValue::error(EvalError::new(
                            EvalErrorKind::TypeMismatch,
                            e.to_string(),
                        ));
                    }
                }
                Err(e) => {
                    return CelValue::error(EvalError::new(
                        EvalErrorKind::TypeMismatch,
                        e.to_string(),
                    ));
                }
            }
        }
        CelValue::Message(Box::new(BuffaMessageValue::new(msg)))
    }

    fn message_field_access(
        &self,
        msg: &dyn MessageValue,
        field: &str,
        optional: bool,
        strong_enums: bool,
    ) -> CelValue {
        if let Some(pm) = msg.as_any().downcast_ref::<ProtoArcMessageValue>() {
            return protoarc_field_access(pm, field, optional, strong_enums, &self.pool);
        }
        let Some(bm) = msg.as_any().downcast_ref::<BuffaMessageValue>() else {
            return CelValue::error(EvalError::type_mismatch(
                "BuffaMessageValue",
                msg.type_name(),
            ));
        };
        let desc = bm.msg.message_descriptor();
        let Some(fd) = desc.field_by_name(field) else {
            return CelValue::error(EvalError::new(
                EvalErrorKind::FieldNotFound,
                format!("no such field '{}' on '{}'", field, desc.full_name()),
            ));
        };

        let present = protoarc_wire::descriptor_path::dynamic_has_field(&bm.msg, fd);
        if optional && !present {
            return CelValue::optional_none();
        }
        if !present
            && let FieldKind::Singular(SingularKind::Message(sub_idx)) = fd.kind()
        {
            let full = bm.msg.pool().message(sub_idx).full_name();
            if full == "google.protobuf.Timestamp"
                || full == "google.protobuf.Duration"
                || full == "google.protobuf.Any"
                || is_wrapper_type(full)
            {
                return if optional {
                    CelValue::optional_none()
                } else {
                    CelValue::Null
                };
            }
        }

        let raw_val = bm.msg.get(fd).to_owned();
        let cel_val = match buffa_value_to_cel(&raw_val, fd, strong_enums, self) {
            Ok(v) => v,
            Err(e) => {
                return CelValue::error(EvalError::new(
                    EvalErrorKind::InvalidArgument,
                    e.to_string(),
                ));
            }
        };
        if optional {
            CelValue::optional_some(cel_val)
        } else {
            cel_val
        }
    }

    fn message_has_field(&self, msg: &dyn MessageValue, field: &str) -> CelValue {
        if let Some(pm) = msg.as_any().downcast_ref::<ProtoArcMessageValue>() {
            return match protoarc_has_field(pm, field) {
                Ok(b) => CelValue::Bool(b),
                Err(e) => CelValue::error(e),
            };
        }
        let Some(bm) = msg.as_any().downcast_ref::<BuffaMessageValue>() else {
            return CelValue::error(EvalError::type_mismatch(
                "BuffaMessageValue",
                msg.type_name(),
            ));
        };
        let desc = bm.msg.message_descriptor();
        let Some(fd) = desc.field_by_name(field) else {
            return CelValue::error(EvalError::new(
                EvalErrorKind::FieldNotFound,
                format!("no such field '{}' on '{}'", field, desc.full_name()),
            ));
        };
        CelValue::Bool(protoarc_wire::descriptor_path::dynamic_has_field(
            &bm.msg, fd,
        ))
    }

    fn get_extension_value(
        &self,
        _msg: &dyn MessageValue,
        _ext_name: &str,
        _optional: bool,
        _strong_enums: bool,
    ) -> Option<CelValue> {
        None
    }

    fn has_extension(&self, _msg: &dyn MessageValue, _ext_name: &str) -> Option<bool> {
        None
    }
}

pub(crate) fn is_wrapper_type(full_name: &str) -> bool {
    matches!(
        full_name,
        "google.protobuf.BoolValue"
            | "google.protobuf.Int32Value"
            | "google.protobuf.Int64Value"
            | "google.protobuf.UInt32Value"
            | "google.protobuf.UInt64Value"
            | "google.protobuf.FloatValue"
            | "google.protobuf.DoubleValue"
            | "google.protobuf.StringValue"
            | "google.protobuf.BytesValue"
    )
}

fn buffa_singular_to_cel(
    val: &BuffaValue,
    kind: SingularKind,
    strong_enums: bool,
    reg: &BuffaProtoRegistry,
) -> Result<CelValue, CelError> {
    match val {
        BuffaValue::Bool(b) => Ok(CelValue::Bool(*b)),
        BuffaValue::I32(v) => Ok(CelValue::Int(*v as i64)),
        BuffaValue::I64(v) => Ok(CelValue::Int(*v)),
        BuffaValue::U32(v) => Ok(CelValue::UInt(*v as u64)),
        BuffaValue::U64(v) => Ok(CelValue::UInt(*v)),
        BuffaValue::F32(v) => Ok(CelValue::Double(*v as f64)),
        BuffaValue::F64(v) => Ok(CelValue::Double(*v)),
        BuffaValue::String(s) => Ok(CelValue::String(Arc::from(s.as_str()))),
        BuffaValue::Bytes(b) => Ok(CelValue::Bytes(Arc::from(b.as_slice()))),
        BuffaValue::EnumNumber(n) => {
            if strong_enums && let SingularKind::Enum(eidx) = kind {
                Ok(CelValue::Enum(CelEnumValue::new(
                    reg.pool.enumeration(eidx).full_name(),
                    *n,
                )))
            } else {
                Ok(CelValue::Int(*n as i64))
            }
        }
        BuffaValue::Message(m) => {
            let full_name = m.message_descriptor().full_name().to_string();
            reg.wrap_wkt_or_dynamic(m.clone(), &full_name)
        }
        BuffaValue::List(_) | BuffaValue::Map(_) => Err(CelError::InvalidArgument(
            "nested aggregate value in protobuf field".into(),
        )),
    }
}

pub fn buffa_value_to_cel(
    val: &BuffaValue,
    fd: &FieldDescriptor,
    strong_enums: bool,
    reg: &BuffaProtoRegistry,
) -> Result<CelValue, CelError> {
    buffa_value_with_field_kind_to_cel(val, fd.kind(), strong_enums, reg)
}

fn buffa_value_with_field_kind_to_cel(
    val: &BuffaValue,
    kind: FieldKind,
    strong_enums: bool,
    reg: &BuffaProtoRegistry,
) -> Result<CelValue, CelError> {
    match val {
        BuffaValue::List(items) => {
            let elem_kind = match kind {
                FieldKind::List(sk) | FieldKind::Singular(sk) => sk,
                FieldKind::Map { .. } => {
                    return Err(CelError::Descriptor(
                        "expected list or singular field kind for list value".into(),
                    ));
                }
            };
            let elems = items
                .iter()
                .map(|item| buffa_singular_to_cel(item, elem_kind, strong_enums, reg))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CelValue::List(Arc::from(elems)))
        }
        BuffaValue::Map(map) => {
            let FieldKind::Map { value: val_kind, .. } = kind else {
                return Err(CelError::Descriptor(format!(
                    "expected map field kind, got {kind:?}"
                )));
            };
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map.iter() {
                let ck = match k {
                    MapKey::Bool(b) => CelMapKey::Bool(*b),
                    MapKey::I32(i) => CelMapKey::Int(*i as i64),
                    MapKey::I64(i) => CelMapKey::Int(*i),
                    MapKey::U32(u) => CelMapKey::UInt(*u as u64),
                    MapKey::U64(u) => CelMapKey::UInt(*u),
                    MapKey::String(s) => CelMapKey::String(Arc::from(s.as_str())),
                };
                let cv = buffa_singular_to_cel(v, val_kind, strong_enums, reg)?;
                pairs.push((ck, cv));
            }
            Ok(CelValue::Map(Arc::new(CelValueMap::from_entries(pairs))))
        }
        singular => {
            let sk = match kind {
                FieldKind::Singular(sk) | FieldKind::List(sk) => sk,
                FieldKind::Map { .. } => {
                    return Err(CelError::Descriptor(
                        "expected singular field kind for singular value".into(),
                    ));
                }
            };
            buffa_singular_to_cel(singular, sk, strong_enums, reg)
        }
    }
}

/// Convert a `buffa_descriptor::Value` (singular or aggregate) directly to `cel_core::Value`
/// using `FieldKind`.
pub fn buffa_value_with_kind_to_cel(
    val: &BuffaValue,
    kind: FieldKind,
    pool: &Arc<DescriptorPool>,
) -> Result<CelValue, CelError> {
    let reg = BuffaProtoRegistry::new(Arc::clone(pool));
    buffa_value_with_field_kind_to_cel(val, kind, true, &reg)
}

/// Convert `cel.expr.CheckedExpr` (buffa struct) into `cel_core::Ast`.
pub fn checked_expr_to_ast(checked: &cel_pb::CheckedExpr) -> Result<Ast, CelError> {
    let root = checked
        .expr
        .as_option()
        .ok_or_else(|| CelError::InvalidArgument("CheckedExpr.expr is missing".to_string()))?;
    let spanned = proto_expr_to_spanned(root)?;
    let mut type_map = HashMap::with_capacity(checked.type_map.len());
    for (id, ty) in &checked.type_map {
        type_map.insert(*id, proto_type_to_cel(ty)?);
    }
    let mut reference_map = HashMap::with_capacity(checked.reference_map.len());
    for (id, r) in &checked.reference_map {
        reference_map.insert(
            *id,
            ReferenceInfo {
                name: r.name.clone(),
                overload_ids: r.overload_id.clone(),
                value: r
                    .value
                    .as_option()
                    .map(proto_const_to_cel_const)
                    .transpose()?,
                enum_type: None,
            },
        );
    }
    Ok(Ast::new_checked(
        spanned,
        "",
        CheckResult {
            type_map,
            reference_map,
            errors: Vec::new(),
        },
    ))
}

/// Convert a `cel_core::Ast` into `cel.expr.CheckedExpr` (useful for authoring predicates/edits).
pub fn ast_to_checked_expr(ast: &Ast) -> Result<cel_pb::CheckedExpr, CelError> {
    let info = ast
        .type_info()
        .ok_or_else(|| CelError::InvalidArgument("Ast is not type-checked".to_string()))?;
    let mut out = cel_pb::CheckedExpr {
        expr: Some(spanned_to_proto_expr(ast.expr())?).into(),
        source_info: None.into(),
        expr_version: String::new(),
        ..Default::default()
    };
    for (id, ty) in &info.type_map {
        if !matches!(ty, CelType::Dyn) {
            out.type_map.insert(*id, cel_type_to_proto(ty));
        }
    }
    for (id, r) in &info.reference_map {
        out.reference_map.insert(
            *id,
            cel_pb::Reference {
                name: r.name.clone(),
                overload_id: r.overload_ids.clone(),
                value: r.value.as_ref().map(cel_const_to_proto).into(),
                ..Default::default()
            },
        );
    }
    Ok(out)
}

/// Evaluate a `cel.expr.CheckedExpr` with bound variables over `BuffaProtoRegistry`,
/// returning `Ok(Err(EvalError))` on CEL runtime evaluation errors while preserving `Err(CelError)`
/// for malformed AST/setup errors.
pub fn eval_checked_expr_detailed(
    checked: &cel_pb::CheckedExpr,
    vars: &[(&str, CelValue)],
    pool: &Arc<DescriptorPool>,
) -> Result<Result<CelValue, EvalError>, CelError> {
    let ast = checked_expr_to_ast(checked)?;
    let env = Env::with_standard_library()
        .with_all_extensions()
        .with_proto_registry(Arc::new(BuffaProtoRegistry::new(Arc::clone(pool))));
    let program = env
        .program(&ast)
        .map_err(|e| CelError::InvalidArgument(format!("CEL program setup failed: {e}")))?;
    let mut activation = MapActivation::new();
    for (name, val) in vars {
        activation.insert(*name, val.clone());
    }
    match program.eval(&activation) {
        CelValue::Error(err) => Ok(Err((*err).clone())),
        other => Ok(Ok(other)),
    }
}

/// Evaluate a `cel.expr.CheckedExpr` with bound variables over `BuffaProtoRegistry`.
pub fn eval_checked_expr(
    checked: &cel_pb::CheckedExpr,
    vars: &[(&str, CelValue)],
    pool: &Arc<DescriptorPool>,
) -> Result<CelValue, CelError> {
    match eval_checked_expr_detailed(checked, vars, pool)? {
        Ok(val) => Ok(val),
        Err(err) => Err(CelError::InvalidArgument(format!(
            "CEL evaluation error: {err}"
        ))),
    }
}

fn set_field_by_number(
    msg: &mut DynamicMessage,
    number: u32,
    val: BuffaValue,
) -> Result<(), CelError> {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field(number)
        .ok_or_else(|| {
            CelError::Descriptor(format!(
                "message '{}' missing field #{number}",
                msg.message_descriptor().full_name()
            ))
        })?;
    msg.try_set(fd, val)
        .map_err(|e| CelError::InvalidArgument(e.to_string()))
}

/// Convert `cel.expr.Value` to `buffa_descriptor::Value` matching `BuffaFieldShape`.
pub fn proto_value_to_buffa(
    val: &cel_pb::Value,
    shape: BuffaFieldShape,
    pool: &Arc<DescriptorPool>,
) -> Result<BuffaValue, CelError> {
    match shape {
        BuffaFieldShape::List(elem_kind) => {
            let Some(cel_pb::value::Kind::ListValue(lv)) = &val.kind else {
                return Err(CelError::InvalidArgument(
                    "expected ListValue for repeated field".to_string(),
                ));
            };
            let mut items = Vec::with_capacity(lv.values.len());
            for item in &lv.values {
                items.push(proto_singular_to_buffa(item, elem_kind, pool)?);
            }
            Ok(BuffaValue::List(items))
        }
        BuffaFieldShape::Map { key, value } => {
            let Some(cel_pb::value::Kind::MapValue(mv)) = &val.kind else {
                return Err(CelError::InvalidArgument(
                    "expected MapValue for map field".to_string(),
                ));
            };
            let mut entries = Vec::with_capacity(mv.entries.len());
            for entry in &mv.entries {
                let k_val = entry
                    .key
                    .as_option()
                    .ok_or_else(|| CelError::InvalidArgument("map entry missing key".into()))?;
                let v_val = entry
                    .value
                    .as_option()
                    .ok_or_else(|| CelError::InvalidArgument("map entry missing value".into()))?;
                let mk = proto_value_to_map_key(k_val, key)?;
                let bv = proto_singular_to_buffa(v_val, value, pool)?;
                entries.push((mk, bv));
            }
            Ok(BuffaValue::Map(MapValue::from_entries(entries)))
        }
        BuffaFieldShape::Singular(kind) => proto_singular_to_buffa(val, kind, pool),
    }
}

fn proto_value_to_map_key(val: &cel_pb::Value, key_kind: ScalarType) -> Result<MapKey, CelError> {
    let Some(kind) = &val.kind else {
        return Err(CelError::InvalidArgument("empty map key Value".into()));
    };
    match (kind, key_kind) {
        (cel_pb::value::Kind::BoolValue(b), ScalarType::Bool) => Ok(MapKey::Bool(*b)),
        (
            cel_pb::value::Kind::Int64Value(i),
            ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32,
        ) => {
            let narrowed = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 map key overflow: {i}")))?;
            Ok(MapKey::I32(narrowed))
        }
        (
            cel_pb::value::Kind::Int64Value(i),
            ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64,
        ) => Ok(MapKey::I64(*i)),
        (cel_pb::value::Kind::Uint64Value(u), ScalarType::Uint32 | ScalarType::Fixed32) => {
            let narrowed = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 map key overflow: {u}")))?;
            Ok(MapKey::U32(narrowed))
        }
        (cel_pb::value::Kind::Uint64Value(u), ScalarType::Uint64 | ScalarType::Fixed64) => {
            Ok(MapKey::U64(*u))
        }
        (cel_pb::value::Kind::StringValue(s), ScalarType::String) => Ok(MapKey::String(s.clone())),
        _ => Err(CelError::InvalidArgument(format!(
            "map key value does not match expected kind {key_kind:?}"
        ))),
    }
}

fn build_wrapper_message(
    msg_idx: MessageIndex,
    pool: &Arc<DescriptorPool>,
    inner: BuffaValue,
) -> Result<BuffaValue, CelError> {
    let mut msg = DynamicMessage::new(Arc::clone(pool), msg_idx);
    set_field_by_number(&mut msg, 1, inner)?;
    Ok(BuffaValue::Message(msg))
}

fn proto_singular_to_buffa(
    val: &cel_pb::Value,
    target_kind: SingularKind,
    pool: &Arc<DescriptorPool>,
) -> Result<BuffaValue, CelError> {
    let Some(kind) = &val.kind else {
        return Err(CelError::InvalidArgument("Value.kind must be set".into()));
    };
    match (kind, target_kind) {
        (cel_pb::value::Kind::BoolValue(b), SingularKind::Scalar(ScalarType::Bool)) => {
            Ok(BuffaValue::Bool(*b))
        }
        (
            cel_pb::value::Kind::Int64Value(i),
            SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32),
        ) => {
            let narrowed = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 overflow: {i}")))?;
            Ok(BuffaValue::I32(narrowed))
        }
        (
            cel_pb::value::Kind::Int64Value(i),
            SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64),
        ) => Ok(BuffaValue::I64(*i)),
        (
            cel_pb::value::Kind::Uint64Value(u),
            SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32),
        ) => {
            let narrowed = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 overflow: {u}")))?;
            Ok(BuffaValue::U32(narrowed))
        }
        (
            cel_pb::value::Kind::Uint64Value(u),
            SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64),
        ) => Ok(BuffaValue::U64(*u)),
        (cel_pb::value::Kind::DoubleValue(d), SingularKind::Scalar(ScalarType::Float)) => {
            Ok(BuffaValue::F32(*d as f32))
        }
        (cel_pb::value::Kind::DoubleValue(d), SingularKind::Scalar(ScalarType::Double)) => {
            Ok(BuffaValue::F64(*d))
        }
        (cel_pb::value::Kind::StringValue(s), SingularKind::Scalar(ScalarType::String)) => {
            Ok(BuffaValue::String(s.clone()))
        }
        (cel_pb::value::Kind::BytesValue(b), SingularKind::Scalar(ScalarType::Bytes)) => {
            Ok(BuffaValue::Bytes(b.to_vec()))
        }
        (cel_pb::value::Kind::EnumValue(ev), SingularKind::Enum(eidx)) => {
            let ed = pool.enumeration(eidx);
            if !ev.r#type.is_empty() && ev.r#type != ed.full_name() {
                return Err(CelError::InvalidArgument(format!(
                    "enum type mismatch: expected '{}', got '{}'",
                    ed.full_name(),
                    ev.r#type
                )));
            }
            Ok(BuffaValue::EnumNumber(ev.value))
        }
        (cel_pb::value::Kind::Int64Value(i), SingularKind::Enum(_)) => {
            let n = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("enum i32 overflow: {i}")))?;
            Ok(BuffaValue::EnumNumber(n))
        }
        (cel_pb::value::Kind::NullValue(_), SingularKind::Enum(eidx))
            if pool.enumeration(eidx).full_name() == "google.protobuf.NullValue" =>
        {
            Ok(BuffaValue::EnumNumber(0))
        }
        (cel_pb::value::Kind::NullValue(_), _) => Err(CelError::InvalidArgument(
            "cannot set null into non-null field; remove the field to clear it".to_string(),
        )),
        (cel_pb::value::Kind::BoolValue(b), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.BoolValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::Bool(*b))
        }
        (cel_pb::value::Kind::Int64Value(i), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Int32Value" =>
        {
            let n = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 overflow: {i}")))?;
            build_wrapper_message(midx, pool, BuffaValue::I32(n))
        }
        (cel_pb::value::Kind::Int64Value(i), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Int64Value" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::I64(*i))
        }
        (cel_pb::value::Kind::Uint64Value(u), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.UInt32Value" =>
        {
            let n = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 overflow: {u}")))?;
            build_wrapper_message(midx, pool, BuffaValue::U32(n))
        }
        (cel_pb::value::Kind::Uint64Value(u), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.UInt64Value" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::U64(*u))
        }
        (cel_pb::value::Kind::DoubleValue(d), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.FloatValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::F32(*d as f32))
        }
        (cel_pb::value::Kind::DoubleValue(d), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.DoubleValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::F64(*d))
        }
        (cel_pb::value::Kind::StringValue(s), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.StringValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::String(s.clone()))
        }
        (cel_pb::value::Kind::BytesValue(b), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.BytesValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::Bytes(b.to_vec()))
        }
        (cel_pb::value::Kind::ObjectValue(any), SingularKind::Message(midx)) => {
            let desc = pool.message(midx);
            if desc.full_name() == "google.protobuf.Any" {
                let mut msg = DynamicMessage::new(Arc::clone(pool), midx);
                set_field_by_number(&mut msg, 1, BuffaValue::String(any.type_url.clone()))?;
                set_field_by_number(&mut msg, 2, BuffaValue::Bytes(any.value.to_vec()))?;
                return Ok(BuffaValue::Message(msg));
            }
            let inner_name = strip_type_url_prefix(&any.type_url)?;
            if inner_name != desc.full_name() {
                return Err(CelError::InvalidArgument(format!(
                    "ObjectValue type mismatch: expected '{}', got '{inner_name}'",
                    desc.full_name()
                )));
            }
            let target_idx = pool.message_index(inner_name).unwrap_or(midx);
            let decoded = DynamicMessage::decode(Arc::clone(pool), target_idx, any.value.as_ref())
                .map_err(|e| {
                    CelError::InvalidArgument(format!("failed to decode '{inner_name}': {e}"))
                })?;
            Ok(BuffaValue::Message(decoded))
        }
        _ => Err(CelError::InvalidArgument(format!(
            "Value kind does not match target field kind {target_kind:?}"
        ))),
    }
}

/// Convert `cel_core::Value` to `buffa_descriptor::Value` matching `BuffaFieldShape`.
pub fn cel_to_buffa_value(
    val: &CelValue,
    shape: BuffaFieldShape,
    pool: &Arc<DescriptorPool>,
) -> Result<BuffaValue, CelError> {
    match shape {
        BuffaFieldShape::List(elem_kind) => {
            let CelValue::List(items) = val else {
                return Err(CelError::InvalidArgument(format!(
                    "expected CEL List, got {}",
                    val.cel_type().display_name()
                )));
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(cel_singular_to_buffa(item, elem_kind, pool)?);
            }
            Ok(BuffaValue::List(out))
        }
        BuffaFieldShape::Map { key, value } => {
            let CelValue::Map(map) = val else {
                return Err(CelError::InvalidArgument(format!(
                    "expected CEL Map, got {}",
                    val.cel_type().display_name()
                )));
            };
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map.iter() {
                let mk = cel_map_key_to_buffa(k, key)?;
                let bv = cel_singular_to_buffa(v, value, pool)?;
                entries.push((mk, bv));
            }
            Ok(BuffaValue::Map(MapValue::from_entries(entries)))
        }
        BuffaFieldShape::Singular(kind) => cel_singular_to_buffa(val, kind, pool),
    }
}

fn cel_map_key_to_buffa(key: &CelMapKey, expected: ScalarType) -> Result<MapKey, CelError> {
    match (key, expected) {
        (CelMapKey::Bool(b), ScalarType::Bool) => Ok(MapKey::Bool(*b)),
        (CelMapKey::Int(i), ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            let narrowed = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 map key overflow: {i}")))?;
            Ok(MapKey::I32(narrowed))
        }
        (CelMapKey::Int(i), ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            Ok(MapKey::I64(*i))
        }
        (CelMapKey::UInt(u), ScalarType::Uint32 | ScalarType::Fixed32) => {
            let narrowed = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 map key overflow: {u}")))?;
            Ok(MapKey::U32(narrowed))
        }
        (CelMapKey::UInt(u), ScalarType::Uint64 | ScalarType::Fixed64) => Ok(MapKey::U64(*u)),
        (CelMapKey::String(s), ScalarType::String) => Ok(MapKey::String(s.to_string())),
        _ => Err(CelError::InvalidArgument(format!(
            "CEL map key {key:?} incompatible with {expected:?}"
        ))),
    }
}

fn cel_singular_to_buffa(
    val: &CelValue,
    target_kind: SingularKind,
    pool: &Arc<DescriptorPool>,
) -> Result<BuffaValue, CelError> {
    match (val, target_kind) {
        (CelValue::Bool(b), SingularKind::Scalar(ScalarType::Bool)) => Ok(BuffaValue::Bool(*b)),
        (
            CelValue::Int(i),
            SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32),
        ) => {
            let n = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 overflow: {i}")))?;
            Ok(BuffaValue::I32(n))
        }
        (
            CelValue::Int(i),
            SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64),
        ) => Ok(BuffaValue::I64(*i)),
        (
            CelValue::UInt(u),
            SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32),
        ) => {
            let n = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 overflow: {u}")))?;
            Ok(BuffaValue::U32(n))
        }
        (
            CelValue::UInt(u),
            SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64),
        ) => Ok(BuffaValue::U64(*u)),
        (CelValue::Double(d), SingularKind::Scalar(ScalarType::Float)) => {
            Ok(BuffaValue::F32(*d as f32))
        }
        (CelValue::Double(d), SingularKind::Scalar(ScalarType::Double)) => Ok(BuffaValue::F64(*d)),
        (CelValue::String(s), SingularKind::Scalar(ScalarType::String)) => {
            Ok(BuffaValue::String(s.to_string()))
        }
        (CelValue::Bytes(b), SingularKind::Scalar(ScalarType::Bytes)) => {
            Ok(BuffaValue::Bytes(b.to_vec()))
        }
        (CelValue::Enum(ev), SingularKind::Enum(eidx)) => {
            let ed = pool.enumeration(eidx);
            if ev.type_name.as_ref() != ed.full_name() {
                return Err(CelError::InvalidArgument(format!(
                    "enum type mismatch: expected '{}', got '{}'",
                    ed.full_name(),
                    ev.type_name
                )));
            }
            Ok(BuffaValue::EnumNumber(ev.value))
        }
        (CelValue::Int(i), SingularKind::Enum(_)) => {
            let n = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("enum i32 overflow: {i}")))?;
            Ok(BuffaValue::EnumNumber(n))
        }
        (CelValue::Message(m), SingularKind::Message(midx)) => {
            let desc = pool.message(midx);
            if let Some(bm) = m.as_any().downcast_ref::<BuffaMessageValue>() {
                if desc.full_name() == "google.protobuf.Any" {
                    let any = PbAny {
                        type_url: canonical_type_url(bm.msg.message_descriptor().full_name()),
                        value: bm.msg.encode_to_vec().into(),
                        ..Default::default()
                    };
                    let mut out = DynamicMessage::new(Arc::clone(pool), midx);
                    set_field_by_number(&mut out, 1, BuffaValue::String(any.type_url))?;
                    set_field_by_number(&mut out, 2, BuffaValue::Bytes(any.value.to_vec()))?;
                    return Ok(BuffaValue::Message(out));
                }
                if bm.msg.message_descriptor().full_name() == desc.full_name() {
                    return Ok(BuffaValue::Message(bm.msg.clone()));
                }
            }
            Err(CelError::InvalidArgument(format!(
                "message type '{}' incompatible with '{}'",
                m.type_name(),
                desc.full_name()
            )))
        }
        (CelValue::Timestamp(ts), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Timestamp" =>
        {
            let target_idx = pool
                .message_index("google.protobuf.Timestamp")
                .unwrap_or(midx);
            let mut msg = DynamicMessage::new(Arc::clone(pool), target_idx);
            set_field_by_number(&mut msg, 1, BuffaValue::I64(ts.seconds))?;
            set_field_by_number(&mut msg, 2, BuffaValue::I32(ts.nanos))?;
            Ok(BuffaValue::Message(msg))
        }
        (CelValue::Duration(d), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Duration" =>
        {
            let target_idx = pool
                .message_index("google.protobuf.Duration")
                .unwrap_or(midx);
            let mut msg = DynamicMessage::new(Arc::clone(pool), target_idx);
            set_field_by_number(&mut msg, 1, BuffaValue::I64(d.seconds))?;
            set_field_by_number(&mut msg, 2, BuffaValue::I32(d.nanos))?;
            Ok(BuffaValue::Message(msg))
        }
        (CelValue::Bool(b), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.BoolValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::Bool(*b))
        }
        (CelValue::Int(i), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Int32Value" =>
        {
            let n = i32::try_from(*i)
                .map_err(|_| CelError::InvalidArgument(format!("i32 overflow: {i}")))?;
            build_wrapper_message(midx, pool, BuffaValue::I32(n))
        }
        (CelValue::Int(i), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.Int64Value" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::I64(*i))
        }
        (CelValue::UInt(u), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.UInt32Value" =>
        {
            let n = u32::try_from(*u)
                .map_err(|_| CelError::InvalidArgument(format!("u32 overflow: {u}")))?;
            build_wrapper_message(midx, pool, BuffaValue::U32(n))
        }
        (CelValue::UInt(u), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.UInt64Value" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::U64(*u))
        }
        (CelValue::Double(d), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.FloatValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::F32(*d as f32))
        }
        (CelValue::Double(d), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.DoubleValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::F64(*d))
        }
        (CelValue::String(s), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.StringValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::String(s.to_string()))
        }
        (CelValue::Bytes(b), SingularKind::Message(midx))
            if pool.message(midx).full_name() == "google.protobuf.BytesValue" =>
        {
            build_wrapper_message(midx, pool, BuffaValue::Bytes(b.to_vec()))
        }
        (CelValue::Null, SingularKind::Enum(eidx))
            if pool.enumeration(eidx).full_name() == "google.protobuf.NullValue" =>
        {
            Ok(BuffaValue::EnumNumber(0))
        }
        (CelValue::Null, _) => Err(CelError::InvalidArgument(
            "cannot convert CEL null to BuffaValue (omit the field or remove it to clear it)"
                .to_string(),
        )),
        _ => Err(CelError::InvalidArgument(format!(
            "CEL value {} incompatible with target kind {target_kind:?}",
            val.cel_type().display_name()
        ))),
    }
}

// ---------------------------------------------------------------------------
// Expr / Type / Constant proto <-> cel_core AST translations
// ---------------------------------------------------------------------------

fn proto_expr_to_spanned(e: &cel_pb::Expr) -> Result<SpannedExpr, CelError> {
    let kind = e
        .expr_kind
        .as_ref()
        .ok_or_else(|| CelError::InvalidArgument("Expr.expr_kind must be set".to_string()))?;
    let node = match kind {
        cel_pb::expr::ExprKind::ConstExpr(c) => match proto_const_to_cel_const(c)? {
            CelConstValue::Null => CelAstExpr::Null,
            CelConstValue::Bool(b) => CelAstExpr::Bool(b),
            CelConstValue::Int(i) => CelAstExpr::Int(i),
            CelConstValue::UInt(u) => CelAstExpr::UInt(u),
            CelConstValue::Double(d) => CelAstExpr::Float(d),
            CelConstValue::String(s) => CelAstExpr::String(s),
            CelConstValue::Bytes(b) => CelAstExpr::Bytes(b),
        },
        cel_pb::expr::ExprKind::IdentExpr(id) => {
            if let Some(stripped) = id.name.strip_prefix('.') {
                CelAstExpr::RootIdent(stripped.to_string())
            } else {
                CelAstExpr::Ident(id.name.clone())
            }
        }
        cel_pb::expr::ExprKind::SelectExpr(sel) => {
            let operand = sel.operand.as_option().ok_or_else(|| {
                CelError::InvalidArgument("Select.operand must be set".to_string())
            })?;
            let inner = proto_expr_to_spanned(operand)?;
            if sel.test_only {
                CelAstExpr::MemberTestOnly {
                    expr: Box::new(inner),
                    field: sel.field.clone(),
                }
            } else {
                CelAstExpr::Member {
                    expr: Box::new(inner),
                    field: sel.field.clone(),
                    optional: false,
                }
            }
        }
        cel_pb::expr::ExprKind::CallExpr(call) => call_to_cel_expr(e.id, call)?,
        cel_pb::expr::ExprKind::ListExpr(list) => {
            let mut elems = Vec::with_capacity(list.elements.len());
            for (idx, item) in list.elements.iter().enumerate() {
                let optional = list.optional_indices.contains(&(idx as i32));
                elems.push(ListElement {
                    expr: proto_expr_to_spanned(item)?,
                    optional,
                });
            }
            CelAstExpr::List(elems)
        }
        cel_pb::expr::ExprKind::StructExpr(st) => {
            if st.message_name.is_empty() {
                let mut entries = Vec::with_capacity(st.entries.len());
                for entry in &st.entries {
                    let Some(cel_pb::expr::create_struct::entry::KeyKind::MapKey(k)) =
                        &entry.key_kind
                    else {
                        return Err(CelError::InvalidArgument(
                            "map CreateStruct entry missing map_key".to_string(),
                        ));
                    };
                    let v = entry.value.as_option().ok_or_else(|| {
                        CelError::InvalidArgument("CreateStruct entry missing value".to_string())
                    })?;
                    entries.push(MapEntry {
                        key: proto_expr_to_spanned(k)?,
                        value: proto_expr_to_spanned(v)?,
                        optional: entry.optional_entry,
                    });
                }
                CelAstExpr::Map(entries)
            } else {
                let mut fields = Vec::with_capacity(st.entries.len());
                for entry in &st.entries {
                    let Some(cel_pb::expr::create_struct::entry::KeyKind::FieldKey(name)) =
                        &entry.key_kind
                    else {
                        return Err(CelError::InvalidArgument(
                            "message CreateStruct entry missing field_key".to_string(),
                        ));
                    };
                    let v = entry.value.as_option().ok_or_else(|| {
                        CelError::InvalidArgument("CreateStruct entry missing value".to_string())
                    })?;
                    fields.push(StructField {
                        name: name.clone(),
                        value: proto_expr_to_spanned(v)?,
                        optional: entry.optional_entry,
                    });
                }
                CelAstExpr::Struct {
                    type_name: Box::new(Spanned::new(
                        e.id,
                        type_name_to_expr(&st.message_name),
                        0..0,
                    )),
                    fields,
                }
            }
        }
        cel_pb::expr::ExprKind::ComprehensionExpr(comp) => {
            let iter_range = comp.iter_range.as_option().ok_or_else(|| {
                CelError::InvalidArgument("Comprehension missing iter_range".into())
            })?;
            let accu_init = comp.accu_init.as_option().ok_or_else(|| {
                CelError::InvalidArgument("Comprehension missing accu_init".into())
            })?;
            let loop_condition = comp.loop_condition.as_option().ok_or_else(|| {
                CelError::InvalidArgument("Comprehension missing loop_condition".into())
            })?;
            let loop_step = comp.loop_step.as_option().ok_or_else(|| {
                CelError::InvalidArgument("Comprehension missing loop_step".into())
            })?;
            let result = comp
                .result
                .as_option()
                .ok_or_else(|| CelError::InvalidArgument("Comprehension missing result".into()))?;
            CelAstExpr::Comprehension(ComprehensionData {
                iter_var: comp.iter_var.clone(),
                iter_var2: comp.iter_var2.clone(),
                iter_range: Box::new(proto_expr_to_spanned(iter_range)?),
                accu_var: comp.accu_var.clone(),
                accu_init: Box::new(proto_expr_to_spanned(accu_init)?),
                loop_condition: Box::new(proto_expr_to_spanned(loop_condition)?),
                loop_step: Box::new(proto_expr_to_spanned(loop_step)?),
                result: Box::new(proto_expr_to_spanned(result)?),
            })
        }
    };
    Ok(Spanned::new(e.id, node, 0..0))
}

fn type_name_to_expr(name: &str) -> CelAstExpr {
    let (is_root, raw) = match name.strip_prefix('.') {
        Some(stripped) => (true, stripped),
        None => (false, name),
    };
    let parts: Vec<&str> = raw.split('.').filter(|s| !s.is_empty()).collect();
    let Some((first, rest)) = parts.split_first() else {
        return CelAstExpr::Ident(String::new());
    };
    let head = if is_root {
        CelAstExpr::RootIdent((*first).to_string())
    } else {
        CelAstExpr::Ident((*first).to_string())
    };
    let mut cur = Spanned::new(0, head, 0..0);
    for seg in rest {
        cur = Spanned::new(
            0,
            CelAstExpr::Member {
                expr: Box::new(cur),
                field: (*seg).to_string(),
                optional: false,
            },
            0..0,
        );
    }
    cur.node
}

fn call_to_cel_expr(expr_id: i64, call: &cel_pb::expr::Call) -> Result<CelAstExpr, CelError> {
    if call.target.as_option().is_none() {
        match (call.function.as_str(), call.args.as_slice()) {
            ("-_", [arg]) => {
                return Ok(CelAstExpr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(proto_expr_to_spanned(arg)?),
                });
            }
            ("!_", [arg]) => {
                return Ok(CelAstExpr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(proto_expr_to_spanned(arg)?),
                });
            }
            ("_+_", [l, r]) => return binary(BinaryOp::Add, l, r),
            ("_-_", [l, r]) => return binary(BinaryOp::Sub, l, r),
            ("_*_", [l, r]) => return binary(BinaryOp::Mul, l, r),
            ("_/_", [l, r]) => return binary(BinaryOp::Div, l, r),
            ("_%_", [l, r]) => return binary(BinaryOp::Mod, l, r),
            ("_==_", [l, r]) => return binary(BinaryOp::Eq, l, r),
            ("_!=_", [l, r]) => return binary(BinaryOp::Ne, l, r),
            ("_<_", [l, r]) => return binary(BinaryOp::Lt, l, r),
            ("_<=_", [l, r]) => return binary(BinaryOp::Le, l, r),
            ("_>_", [l, r]) => return binary(BinaryOp::Gt, l, r),
            ("_>=_", [l, r]) => return binary(BinaryOp::Ge, l, r),
            ("@in" | "_in_", [l, r]) => return binary(BinaryOp::In, l, r),
            ("_&&_", [l, r]) => return binary(BinaryOp::And, l, r),
            ("_||_", [l, r]) => return binary(BinaryOp::Or, l, r),
            ("_?_:_", [c, t, e]) => {
                return Ok(CelAstExpr::Ternary {
                    cond: Box::new(proto_expr_to_spanned(c)?),
                    then_expr: Box::new(proto_expr_to_spanned(t)?),
                    else_expr: Box::new(proto_expr_to_spanned(e)?),
                });
            }
            ("_[_]", [obj, idx]) => {
                return Ok(CelAstExpr::Index {
                    expr: Box::new(proto_expr_to_spanned(obj)?),
                    index: Box::new(proto_expr_to_spanned(idx)?),
                    optional: false,
                });
            }
            ("_[?_]", [obj, idx]) => {
                return Ok(CelAstExpr::Index {
                    expr: Box::new(proto_expr_to_spanned(obj)?),
                    index: Box::new(proto_expr_to_spanned(idx)?),
                    optional: true,
                });
            }
            ("_?._", [obj, field_expr]) => {
                let field = match &field_expr.expr_kind {
                    Some(cel_pb::expr::ExprKind::ConstExpr(c)) => match &c.constant_kind {
                        Some(cel_pb::constant::ConstantKind::StringValue(s)) => s.clone(),
                        _ => {
                            return Err(CelError::InvalidArgument(
                                "optional select field must be string".into(),
                            ));
                        }
                    },
                    _ => {
                        return Err(CelError::InvalidArgument(
                            "optional select field must be constant string".into(),
                        ));
                    }
                };
                return Ok(CelAstExpr::Member {
                    expr: Box::new(proto_expr_to_spanned(obj)?),
                    field,
                    optional: true,
                });
            }
            _ => {}
        }
    }

    let callee = if let Some(target) = call.target.as_option() {
        Spanned::new(
            expr_id,
            CelAstExpr::Member {
                expr: Box::new(proto_expr_to_spanned(target)?),
                field: call.function.clone(),
                optional: false,
            },
            0..0,
        )
    } else {
        Spanned::new(expr_id, CelAstExpr::Ident(call.function.clone()), 0..0)
    };
    let mut args = Vec::with_capacity(call.args.len());
    for a in &call.args {
        args.push(proto_expr_to_spanned(a)?);
    }
    Ok(CelAstExpr::Call {
        expr: Box::new(callee),
        args,
    })
}

fn binary(op: BinaryOp, l: &cel_pb::Expr, r: &cel_pb::Expr) -> Result<CelAstExpr, CelError> {
    Ok(CelAstExpr::Binary {
        op,
        left: Box::new(proto_expr_to_spanned(l)?),
        right: Box::new(proto_expr_to_spanned(r)?),
    })
}

fn proto_const_to_cel_const(c: &cel_pb::Constant) -> Result<CelConstValue, CelError> {
    let Some(kind) = &c.constant_kind else {
        return Err(CelError::InvalidArgument(
            "Constant.constant_kind unset".into(),
        ));
    };
    Ok(match kind {
        cel_pb::constant::ConstantKind::NullValue(_) => CelConstValue::Null,
        cel_pb::constant::ConstantKind::BoolValue(b) => CelConstValue::Bool(*b),
        cel_pb::constant::ConstantKind::Int64Value(i) => CelConstValue::Int(*i),
        cel_pb::constant::ConstantKind::Uint64Value(u) => CelConstValue::UInt(*u),
        cel_pb::constant::ConstantKind::DoubleValue(d) => CelConstValue::Double(*d),
        cel_pb::constant::ConstantKind::StringValue(s) => CelConstValue::String(s.clone()),
        cel_pb::constant::ConstantKind::BytesValue(b) => CelConstValue::Bytes(b.to_vec()),
        cel_pb::constant::ConstantKind::DurationValue(_)
        | cel_pb::constant::ConstantKind::TimestampValue(_) => {
            return Err(CelError::Unsupported(
                "deprecated Duration/Timestamp ConstantKind not supported".into(),
            ));
        }
    })
}

fn proto_type_to_cel(t: &cel_pb::Type) -> Result<CelType, CelError> {
    let Some(kind) = &t.type_kind else {
        return Err(CelError::InvalidArgument(
            "cel.expr.Type.type_kind must be set".into(),
        ));
    };
    Ok(match kind {
        cel_pb::r#type::TypeKind::Dyn(_) => CelType::Dyn,
        cel_pb::r#type::TypeKind::Null(_) => CelType::Null,
        cel_pb::r#type::TypeKind::Primitive(p) => primitive_to_cel(p.to_i32())?,
        cel_pb::r#type::TypeKind::Wrapper(p) => CelType::wrapper(primitive_to_cel(p.to_i32())?),
        cel_pb::r#type::TypeKind::WellKnown(wk) => match wk.to_i32() {
            1 => CelType::Dyn,
            2 => CelType::Timestamp,
            3 => CelType::Duration,
            other => {
                return Err(CelError::Unsupported(format!(
                    "unknown CEL WellKnownType {other}"
                )));
            }
        },
        cel_pb::r#type::TypeKind::ListType(lt) => {
            let elem_pb = lt.elem_type.as_option().ok_or_else(|| {
                CelError::InvalidArgument("ListType.elem_type must be set".into())
            })?;
            let elem = proto_type_to_cel(elem_pb)?;
            CelType::list(elem)
        }
        cel_pb::r#type::TypeKind::MapType(mt) => {
            let key_pb = mt
                .key_type
                .as_option()
                .ok_or_else(|| CelError::InvalidArgument("MapType.key_type must be set".into()))?;
            let val_pb = mt.value_type.as_option().ok_or_else(|| {
                CelError::InvalidArgument("MapType.value_type must be set".into())
            })?;
            let key = proto_type_to_cel(key_pb)?;
            let val = proto_type_to_cel(val_pb)?;
            CelType::map(key, val)
        }
        cel_pb::r#type::TypeKind::Function(ft) => {
            let res_pb = ft.result_type.as_option().ok_or_else(|| {
                CelError::InvalidArgument("FunctionType.result_type must be set".into())
            })?;
            let res = proto_type_to_cel(res_pb)?;
            let params: Vec<CelType> = ft
                .arg_types
                .iter()
                .map(proto_type_to_cel)
                .collect::<Result<_, _>>()?;
            CelType::function(&params, res)
        }
        cel_pb::r#type::TypeKind::MessageType(name) => cel_core::proto_message_to_cel_type(name),
        cel_pb::r#type::TypeKind::TypeParam(p) => CelType::type_param(p),
        cel_pb::r#type::TypeKind::Type(inner) => CelType::type_of(proto_type_to_cel(inner)?),
        cel_pb::r#type::TypeKind::Error(_) => CelType::Error,
        cel_pb::r#type::TypeKind::AbstractType(abs) => {
            let params: Vec<CelType> = abs
                .parameter_types
                .iter()
                .map(proto_type_to_cel)
                .collect::<Result<_, _>>()?;
            CelType::abstract_type(&abs.name, &params)
        }
    })
}

fn primitive_to_cel(p: i32) -> Result<CelType, CelError> {
    match p {
        1 => Ok(CelType::Bool),
        2 => Ok(CelType::Int),
        3 => Ok(CelType::UInt),
        4 => Ok(CelType::Double),
        5 => Ok(CelType::String),
        6 => Ok(CelType::Bytes),
        _ => Err(CelError::InvalidArgument(format!(
            "unknown CEL PrimitiveType {p}"
        ))),
    }
}

fn spanned_to_proto_expr(e: &SpannedExpr) -> Result<cel_pb::Expr, CelError> {
    let expr_kind = match &e.node {
        CelAstExpr::Null => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::NullValue(
                buffa::EnumValue::Known(NullValue::NULL_VALUE),
            )),
            ..Default::default()
        })),
        CelAstExpr::Bool(b) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::BoolValue(*b)),
            ..Default::default()
        })),
        CelAstExpr::Int(i) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::Int64Value(*i)),
            ..Default::default()
        })),
        CelAstExpr::UInt(u) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::Uint64Value(*u)),
            ..Default::default()
        })),
        CelAstExpr::Float(d) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::DoubleValue(*d)),
            ..Default::default()
        })),
        CelAstExpr::String(s) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::StringValue(s.clone())),
            ..Default::default()
        })),
        CelAstExpr::Bytes(b) => cel_pb::expr::ExprKind::ConstExpr(Box::new(cel_pb::Constant {
            constant_kind: Some(cel_pb::constant::ConstantKind::BytesValue(
                bytes::Bytes::copy_from_slice(b),
            )),
            ..Default::default()
        })),
        CelAstExpr::Ident(name) => {
            cel_pb::expr::ExprKind::IdentExpr(Box::new(cel_pb::expr::Ident {
                name: name.clone(),
                ..Default::default()
            }))
        }
        CelAstExpr::RootIdent(name) => {
            cel_pb::expr::ExprKind::IdentExpr(Box::new(cel_pb::expr::Ident {
                name: format!(".{name}"),
                ..Default::default()
            }))
        }
        CelAstExpr::List(elems) => {
            let mut optional_indices = Vec::new();
            let mut out = Vec::with_capacity(elems.len());
            for (idx, el) in elems.iter().enumerate() {
                if el.optional {
                    optional_indices.push(idx as i32);
                }
                out.push(spanned_to_proto_expr(&el.expr)?);
            }
            cel_pb::expr::ExprKind::ListExpr(Box::new(cel_pb::expr::CreateList {
                elements: out,
                optional_indices,
                ..Default::default()
            }))
        }
        CelAstExpr::Map(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for en in entries {
                out.push(cel_pb::expr::create_struct::Entry {
                    id: 0,
                    value: Some(spanned_to_proto_expr(&en.value)?).into(),
                    optional_entry: en.optional,
                    key_kind: Some(cel_pb::expr::create_struct::entry::KeyKind::MapKey(
                        Box::new(spanned_to_proto_expr(&en.key)?),
                    )),
                    ..Default::default()
                });
            }
            cel_pb::expr::ExprKind::StructExpr(Box::new(cel_pb::expr::CreateStruct {
                message_name: String::new(),
                entries: out,
                ..Default::default()
            }))
        }
        CelAstExpr::Struct { type_name, fields } => {
            let msg_name = flatten_type_name(type_name)?;
            let mut out = Vec::with_capacity(fields.len());
            for f in fields {
                out.push(cel_pb::expr::create_struct::Entry {
                    id: 0,
                    value: Some(spanned_to_proto_expr(&f.value)?).into(),
                    optional_entry: f.optional,
                    key_kind: Some(cel_pb::expr::create_struct::entry::KeyKind::FieldKey(
                        f.name.clone(),
                    )),
                    ..Default::default()
                });
            }
            cel_pb::expr::ExprKind::StructExpr(Box::new(cel_pb::expr::CreateStruct {
                message_name: msg_name,
                entries: out,
                ..Default::default()
            }))
        }
        CelAstExpr::Unary { op, expr } => {
            let fname = match op {
                UnaryOp::Neg => "-_",
                UnaryOp::Not => "!_",
            };
            cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
                target: None.into(),
                function: fname.to_string(),
                args: vec![spanned_to_proto_expr(expr)?],
                ..Default::default()
            }))
        }
        CelAstExpr::Binary { op, left, right } => {
            let fname = match op {
                BinaryOp::Add => "_+_",
                BinaryOp::Sub => "_-_",
                BinaryOp::Mul => "_*_",
                BinaryOp::Div => "_/_",
                BinaryOp::Mod => "_%_",
                BinaryOp::Eq => "_==_",
                BinaryOp::Ne => "_!=_",
                BinaryOp::Lt => "_<_",
                BinaryOp::Le => "_<=_",
                BinaryOp::Gt => "_>_",
                BinaryOp::Ge => "_>=_",
                BinaryOp::In => "@in",
                BinaryOp::And => "_&&_",
                BinaryOp::Or => "_||_",
            };
            cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
                target: None.into(),
                function: fname.to_string(),
                args: vec![spanned_to_proto_expr(left)?, spanned_to_proto_expr(right)?],
                ..Default::default()
            }))
        }
        CelAstExpr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
            target: None.into(),
            function: "_?_:_".to_string(),
            args: vec![
                spanned_to_proto_expr(cond)?,
                spanned_to_proto_expr(then_expr)?,
                spanned_to_proto_expr(else_expr)?,
            ],
            ..Default::default()
        })),
        CelAstExpr::Member {
            expr,
            field,
            optional,
        } => {
            if *optional {
                cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
                    target: None.into(),
                    function: "_?._".to_string(),
                    args: vec![
                        spanned_to_proto_expr(expr)?,
                        cel_pb::Expr {
                            id: 0,
                            expr_kind: Some(cel_pb::expr::ExprKind::ConstExpr(Box::new(
                                cel_pb::Constant {
                                    constant_kind: Some(
                                        cel_pb::constant::ConstantKind::StringValue(field.clone()),
                                    ),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }))
            } else {
                cel_pb::expr::ExprKind::SelectExpr(Box::new(cel_pb::expr::Select {
                    operand: Some(spanned_to_proto_expr(expr)?).into(),
                    field: field.clone(),
                    test_only: false,
                    ..Default::default()
                }))
            }
        }
        CelAstExpr::MemberTestOnly { expr, field } => {
            cel_pb::expr::ExprKind::SelectExpr(Box::new(cel_pb::expr::Select {
                operand: Some(spanned_to_proto_expr(expr)?).into(),
                field: field.clone(),
                test_only: true,
                ..Default::default()
            }))
        }
        CelAstExpr::Index {
            expr,
            index,
            optional,
        } => cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
            target: None.into(),
            function: if *optional { "_[?_]" } else { "_[_]" }.to_string(),
            args: vec![spanned_to_proto_expr(expr)?, spanned_to_proto_expr(index)?],
            ..Default::default()
        })),
        CelAstExpr::Call { expr, args } => {
            let p_args: Vec<cel_pb::Expr> = args
                .iter()
                .map(spanned_to_proto_expr)
                .collect::<Result<_, _>>()?;
            match &expr.node {
                CelAstExpr::Member {
                    expr: target,
                    field,
                    optional: false,
                } => cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
                    target: Some(spanned_to_proto_expr(target)?).into(),
                    function: field.clone(),
                    args: p_args,
                    ..Default::default()
                })),
                CelAstExpr::Ident(name) | CelAstExpr::RootIdent(name) => {
                    cel_pb::expr::ExprKind::CallExpr(Box::new(cel_pb::expr::Call {
                        target: None.into(),
                        function: name.clone(),
                        args: p_args,
                        ..Default::default()
                    }))
                }
                _ => {
                    return Err(CelError::InvalidArgument(
                        "unsupported CEL call target expression".into(),
                    ));
                }
            }
        }
        CelAstExpr::Comprehension(c) => {
            cel_pb::expr::ExprKind::ComprehensionExpr(Box::new(cel_pb::expr::Comprehension {
                iter_var: c.iter_var.clone(),
                iter_range: Some(spanned_to_proto_expr(&c.iter_range)?).into(),
                accu_var: c.accu_var.clone(),
                accu_init: Some(spanned_to_proto_expr(&c.accu_init)?).into(),
                loop_condition: Some(spanned_to_proto_expr(&c.loop_condition)?).into(),
                loop_step: Some(spanned_to_proto_expr(&c.loop_step)?).into(),
                result: Some(spanned_to_proto_expr(&c.result)?).into(),
                iter_var2: c.iter_var2.clone(),
                ..Default::default()
            }))
        }
        CelAstExpr::Bind { .. } | CelAstExpr::Error => {
            return Err(CelError::InvalidArgument(
                "cannot serialize Bind or Error CEL AST node".into(),
            ));
        }
    };
    Ok(cel_pb::Expr {
        id: e.id,
        expr_kind: Some(expr_kind),
        ..Default::default()
    })
}

fn flatten_type_name(e: &SpannedExpr) -> Result<String, CelError> {
    match &e.node {
        CelAstExpr::Ident(s) => Ok(s.clone()),
        CelAstExpr::RootIdent(s) => Ok(format!(".{s}")),
        CelAstExpr::Member { expr, field, .. } => {
            Ok(format!("{}.{}", flatten_type_name(expr)?, field))
        }
        _ => Err(CelError::InvalidArgument(
            "invalid type name expression in CEL Struct".into(),
        )),
    }
}

fn cel_const_to_proto(c: &CelConstValue) -> cel_pb::Constant {
    let kind = match c {
        CelConstValue::Null => cel_pb::constant::ConstantKind::NullValue(buffa::EnumValue::Known(
            NullValue::NULL_VALUE,
        )),
        CelConstValue::Bool(b) => cel_pb::constant::ConstantKind::BoolValue(*b),
        CelConstValue::Int(i) => cel_pb::constant::ConstantKind::Int64Value(*i),
        CelConstValue::UInt(u) => cel_pb::constant::ConstantKind::Uint64Value(*u),
        CelConstValue::Double(d) => cel_pb::constant::ConstantKind::DoubleValue(*d),
        CelConstValue::String(s) => cel_pb::constant::ConstantKind::StringValue(s.clone()),
        CelConstValue::Bytes(b) => {
            cel_pb::constant::ConstantKind::BytesValue(bytes::Bytes::copy_from_slice(b))
        }
    };
    cel_pb::Constant {
        constant_kind: Some(kind),
        ..Default::default()
    }
}

fn cel_type_to_proto(t: &CelType) -> cel_pb::Type {
    use cel_pb::r#type::{
        AbstractType, FunctionType, ListType, MapType, PrimitiveType, TypeKind, WellKnownType,
    };
    let kind = match t {
        CelType::Bool => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::BOOL)),
        CelType::Int => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::INT64)),
        CelType::UInt => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::UINT64)),
        CelType::Double => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::DOUBLE)),
        CelType::String => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::STRING)),
        CelType::Bytes => TypeKind::Primitive(buffa::EnumValue::Known(PrimitiveType::BYTES)),
        CelType::Null => TypeKind::Null(buffa::EnumValue::Known(NullValue::NULL_VALUE)),
        CelType::Dyn | CelType::TypeVar(_) | CelType::Optional(_) => TypeKind::Dyn(Box::default()),
        CelType::Timestamp => {
            TypeKind::WellKnown(buffa::EnumValue::Known(WellKnownType::TIMESTAMP))
        }
        CelType::Duration => TypeKind::WellKnown(buffa::EnumValue::Known(WellKnownType::DURATION)),
        CelType::Message(name) => TypeKind::MessageType(name.to_string()),
        CelType::Enum(name) => TypeKind::MessageType(name.to_string()),
        CelType::TypeParam(p) => TypeKind::TypeParam(p.to_string()),
        CelType::Error => TypeKind::Error(Box::default()),
        CelType::List(elem) => TypeKind::ListType(Box::new(ListType {
            elem_type: Some(cel_type_to_proto(elem)).into(),
            ..Default::default()
        })),
        CelType::Map(k, v) => TypeKind::MapType(Box::new(MapType {
            key_type: Some(cel_type_to_proto(k)).into(),
            value_type: Some(cel_type_to_proto(v)).into(),
            ..Default::default()
        })),
        CelType::Type(inner) => TypeKind::Type(Box::new(cel_type_to_proto(inner))),
        CelType::Function { params, result } => TypeKind::Function(Box::new(FunctionType {
            result_type: Some(cel_type_to_proto(result)).into(),
            arg_types: params.iter().map(cel_type_to_proto).collect(),
            ..Default::default()
        })),
        CelType::Wrapper(inner) => {
            let p = match inner.as_ref() {
                CelType::Bool => PrimitiveType::BOOL,
                CelType::Int => PrimitiveType::INT64,
                CelType::UInt => PrimitiveType::UINT64,
                CelType::Double => PrimitiveType::DOUBLE,
                CelType::String => PrimitiveType::STRING,
                CelType::Bytes => PrimitiveType::BYTES,
                _ => PrimitiveType::PRIMITIVE_TYPE_UNSPECIFIED,
            };
            TypeKind::Wrapper(buffa::EnumValue::Known(p))
        }
        CelType::Abstract { name, params } => TypeKind::AbstractType(Box::new(AbstractType {
            name: name.to_string(),
            parameter_types: params.iter().map(cel_type_to_proto).collect(),
            ..Default::default()
        })),
    };
    cel_pb::Type {
        type_kind: Some(kind),
        ..Default::default()
    }
}

/// Convert `PbTimestamp` / `PbDuration` helper (exposed for tests).
pub fn timestamp_to_dynamic(
    pool: Arc<DescriptorPool>,
    msg_idx: MessageIndex,
    ts: &PbTimestamp,
) -> Result<DynamicMessage, CelError> {
    let mut msg = DynamicMessage::new(pool, msg_idx);
    set_field_by_number(&mut msg, 1, BuffaValue::I64(ts.seconds))?;
    set_field_by_number(&mut msg, 2, BuffaValue::I32(ts.nanos))?;
    Ok(msg)
}

pub fn duration_to_dynamic(
    pool: Arc<DescriptorPool>,
    msg_idx: MessageIndex,
    d: &PbDuration,
) -> Result<DynamicMessage, CelError> {
    let mut msg = DynamicMessage::new(pool, msg_idx);
    set_field_by_number(&mut msg, 1, BuffaValue::I64(d.seconds))?;
    set_field_by_number(&mut msg, 2, BuffaValue::I32(d.nanos))?;
    Ok(msg)
}

/// Convert a `cel.expr.Value` into a `buffa_descriptor::Value` for the terminal target of `path`
/// under `root_desc`: an element or map value when the last step carries a subscript, the
/// whole (singular, repeated or map) field otherwise.
///
/// When `path` does not fit `root_desc`, the error is [`CelError::Path`] carrying the
/// [`PathError`](protoarc_wire::PathError) category and its Display text unchanged; errors
/// converting `val` use the other `CelError` variants.
pub fn decode_value_at_path(
    root_desc: &MessageDescriptor,
    path: &CanonicalFieldPath,
    val: &cel_pb::Value,
    pool: &Arc<DescriptorPool>,
) -> Result<BuffaValue, CelError> {
    let (_fd, kind) = terminal_field_shape(pool, root_desc, path)?;
    let shape = BuffaFieldShape::from_field_kind(kind);
    proto_value_to_buffa(val, shape, pool)
}
