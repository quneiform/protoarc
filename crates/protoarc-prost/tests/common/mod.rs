use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use buffa::Message as BuffaMessage;
use buffa_descriptor::generated::descriptor::FileDescriptorSet as BuffaFds;
use prost::Message as ProstMessage;
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use protoarc_rule::{
    FieldPath, FieldVisitor, HasherAlg, MapEntryVisitor, MapKey, MapKeyRef, MapView, NodeKind,
    NodeView, PathStep, RepeatedView, RuleError, Scalar, Subscript, TreeHash, UnknownVisitor,
    ValueVisitor, hash_node_dyn,
};
use protoarc_tree::{
    EditOp, FieldDiff, FieldValue, NodeRef, ProtoTree, RedactionMode, RootedTree, ValueView,
    WireCodec, provisional_chunk_config,
};
use thiserror::Error;

#[derive(Clone, PartialEq, prost::Message)]
pub struct TypedHeader {
    #[prost(uint64, tag = "1")]
    pub chain_id: u64,
    #[prost(uint64, tag = "2")]
    pub height: u64,
    #[prost(bytes = "bytes", tag = "3")]
    pub block_hash: bytes::Bytes,
    #[prost(bytes = "bytes", tag = "4")]
    pub parent_hash: bytes::Bytes,
    #[prost(bytes = "bytes", tag = "5")]
    pub state_root: bytes::Bytes,
    #[prost(int64, tag = "6")]
    pub timestamp: i64,
    #[prost(string, tag = "7")]
    pub proposer: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TypedAccount {
    #[prost(uint64, tag = "1")]
    pub balance: u64,
    #[prost(uint64, tag = "2")]
    pub nonce: u64,
    #[prost(bytes = "bytes", tag = "3")]
    pub code_hash: bytes::Bytes,
    #[prost(string, tag = "4")]
    pub label: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TypedTx {
    #[prost(bytes = "bytes", tag = "1")]
    pub hash: bytes::Bytes,
    #[prost(string, tag = "2")]
    pub sender: String,
    #[prost(uint64, tag = "3")]
    pub amount: u64,
    #[prost(bytes = "bytes", tag = "4")]
    pub payload: bytes::Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TypedSnapshot {
    #[prost(message, optional, tag = "1")]
    pub header: Option<TypedHeader>,
    #[prost(message, repeated, tag = "2")]
    pub txs: Vec<TypedTx>,
    #[prost(btree_map = "string, message", tag = "3")]
    pub accounts: BTreeMap<String, TypedAccount>,
    #[prost(bytes = "bytes", tag = "4")]
    pub extra_data: bytes::Bytes,
    #[prost(string, tag = "5")]
    pub tag: String,
}

#[derive(Debug, Error)]
pub enum TypedError {
    #[error("empty path")]
    EmptyPath,
    #[error("unknown field {0}")]
    UnknownField(u32),
    #[error("type mismatch at field {0}")]
    TypeMismatch(u32),
    #[error("index {0} out of bounds")]
    IndexOutOfBounds(usize),
    #[error("prost decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("rule error: {0}")]
    Rule(#[from] RuleError),
}

// ── NodeView implementations for TypedSnapshot ───────────────────────────────

impl NodeView<TreeHash> for TypedHeader {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        usize::from(self.chain_id != 0)
            + usize::from(self.height != 0)
            + usize::from(!self.block_hash.is_empty())
            + usize::from(!self.parent_hash.is_empty())
            + usize::from(!self.state_root.is_empty())
            + usize::from(self.timestamp != 0)
            + usize::from(!self.proposer.is_empty())
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        if self.chain_id != 0 {
            v.visit_scalar(1, Scalar::Uint64(self.chain_id))?;
        }
        if self.height != 0 {
            v.visit_scalar(2, Scalar::Uint64(self.height))?;
        }
        if !self.block_hash.is_empty() {
            v.visit_bytes(3, &self.block_hash)?;
        }
        if !self.parent_hash.is_empty() {
            v.visit_bytes(4, &self.parent_hash)?;
        }
        if !self.state_root.is_empty() {
            v.visit_bytes(5, &self.state_root)?;
        }
        if self.timestamp != 0 {
            v.visit_scalar(6, Scalar::Int64(self.timestamp))?;
        }
        if !self.proposer.is_empty() {
            v.visit_string(7, &self.proposer)?;
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _v: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

impl NodeView<TreeHash> for TypedAccount {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        usize::from(self.balance != 0)
            + usize::from(self.nonce != 0)
            + usize::from(!self.code_hash.is_empty())
            + usize::from(!self.label.is_empty())
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        if self.balance != 0 {
            v.visit_scalar(1, Scalar::Uint64(self.balance))?;
        }
        if self.nonce != 0 {
            v.visit_scalar(2, Scalar::Uint64(self.nonce))?;
        }
        if !self.code_hash.is_empty() {
            v.visit_bytes(3, &self.code_hash)?;
        }
        if !self.label.is_empty() {
            v.visit_string(4, &self.label)?;
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _v: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

impl NodeView<TreeHash> for TypedTx {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        usize::from(!self.hash.is_empty())
            + usize::from(!self.sender.is_empty())
            + usize::from(self.amount != 0)
            + usize::from(!self.payload.is_empty())
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        if !self.hash.is_empty() {
            v.visit_bytes(1, &self.hash)?;
        }
        if !self.sender.is_empty() {
            v.visit_string(2, &self.sender)?;
        }
        if self.amount != 0 {
            v.visit_scalar(3, Scalar::Uint64(self.amount))?;
        }
        if !self.payload.is_empty() {
            v.visit_bytes(4, &self.payload)?;
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _v: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

struct TypedTxList<'a>(&'a [TypedTx]);

impl RepeatedView<TreeHash> for TypedTxList<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        for tx in self.0 {
            v.visit_message_node(tx)?;
        }
        Ok(())
    }
}

struct TypedAccountMap<'a>(&'a BTreeMap<String, TypedAccount>);

impl MapView<TreeHash> for TypedAccountMap<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        for (k, acct) in self.0 {
            v.begin_entry(MapKeyRef::String(k.as_str()))?;
            v.visit_message_node(acct)?;
        }
        Ok(())
    }
}

impl NodeView<TreeHash> for TypedSnapshot {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        usize::from(self.header.is_some())
            + usize::from(!self.txs.is_empty())
            + usize::from(!self.accounts.is_empty())
            + usize::from(!self.extra_data.is_empty())
            + usize::from(!self.tag.is_empty())
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, v: &mut V) -> Result<(), V::Error> {
        if let Some(ref h) = self.header {
            v.visit_message_node(1, h)?;
        }
        if !self.txs.is_empty() {
            v.visit_repeated(2, &TypedTxList(&self.txs))?;
        }
        if !self.accounts.is_empty() {
            v.visit_map(3, &TypedAccountMap(&self.accounts))?;
        }
        if !self.extra_data.is_empty() {
            v.visit_bytes(4, &self.extra_data)?;
        }
        if !self.tag.is_empty() {
            v.visit_string(5, &self.tag)?;
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _v: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

// ── ProtoTree / RootedTree / WireCodec for TypedSnapshot ─────────────────────

impl WireCodec<()> for TypedSnapshot {
    type Error = TypedError;

    fn decode_wire(_schema: &(), bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(TypedSnapshot::decode(bytes)?)
    }

    fn encode_wire(&self, _schema: &()) -> Result<Vec<u8>, Self::Error> {
        Ok(self.encode_to_vec())
    }
}

impl RootedTree for TypedSnapshot {
    type Error = TypedError;

    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error> {
        Ok(hash_node_dyn(
            alg,
            &provisional_chunk_config(),
            RedactionMode::None,
            self,
        )?)
    }
}

fn get_header<'a>(
    h: &'a TypedHeader,
    steps: &[PathStep],
) -> Result<Option<ValueView<'a>>, TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    Ok(match head.field_number {
        1 if h.chain_id != 0 => Some(ValueView::Scalar(Scalar::Uint64(h.chain_id))),
        2 if h.height != 0 => Some(ValueView::Scalar(Scalar::Uint64(h.height))),
        3 if !h.block_hash.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&h.block_hash))),
        4 if !h.parent_hash.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&h.parent_hash))),
        5 if !h.state_root.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&h.state_root))),
        6 if h.timestamp != 0 => Some(ValueView::Scalar(Scalar::Int64(h.timestamp))),
        7 if !h.proposer.is_empty() => Some(ValueView::String(Cow::Borrowed(&h.proposer))),
        1..=7 => None,
        n => return Err(TypedError::UnknownField(n)),
    })
}

fn get_account<'a>(
    a: &'a TypedAccount,
    steps: &[PathStep],
) -> Result<Option<ValueView<'a>>, TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    Ok(match head.field_number {
        1 if a.balance != 0 => Some(ValueView::Scalar(Scalar::Uint64(a.balance))),
        2 if a.nonce != 0 => Some(ValueView::Scalar(Scalar::Uint64(a.nonce))),
        3 if !a.code_hash.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&a.code_hash))),
        4 if !a.label.is_empty() => Some(ValueView::String(Cow::Borrowed(&a.label))),
        1..=4 => None,
        n => return Err(TypedError::UnknownField(n)),
    })
}

fn get_tx<'a>(t: &'a TypedTx, steps: &[PathStep]) -> Result<Option<ValueView<'a>>, TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    Ok(match head.field_number {
        1 if !t.hash.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&t.hash))),
        2 if !t.sender.is_empty() => Some(ValueView::String(Cow::Borrowed(&t.sender))),
        3 if t.amount != 0 => Some(ValueView::Scalar(Scalar::Uint64(t.amount))),
        4 if !t.payload.is_empty() => Some(ValueView::Bytes(Cow::Borrowed(&t.payload))),
        1..=4 => None,
        n => return Err(TypedError::UnknownField(n)),
    })
}

fn apply_header(h: &mut TypedHeader, steps: &[PathStep], op: &EditOp) -> Result<(), TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    match (head.field_number, op) {
        (1, EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v)))) => h.chain_id = *v,
        (1, EditOp::Remove) => h.chain_id = 0,
        (2, EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v)))) => h.height = *v,
        (2, EditOp::Remove) => h.height = 0,
        (3, EditOp::Set(FieldValue::Bytes(b))) => h.block_hash = b.clone(),
        (3, EditOp::Remove) => h.block_hash = bytes::Bytes::new(),
        (4, EditOp::Set(FieldValue::Bytes(b))) => h.parent_hash = b.clone(),
        (4, EditOp::Remove) => h.parent_hash = bytes::Bytes::new(),
        (5, EditOp::Set(FieldValue::Bytes(b))) => h.state_root = b.clone(),
        (5, EditOp::Remove) => h.state_root = bytes::Bytes::new(),
        (6, EditOp::Set(FieldValue::Scalar(Scalar::Int64(v)))) => h.timestamp = *v,
        (6, EditOp::Remove) => h.timestamp = 0,
        (7, EditOp::Set(FieldValue::String(s))) => h.proposer = s.as_ref().to_owned(),
        (7, EditOp::Remove) => h.proposer.clear(),
        (n, _) => return Err(TypedError::TypeMismatch(n)),
    }
    Ok(())
}

fn apply_account(a: &mut TypedAccount, steps: &[PathStep], op: &EditOp) -> Result<(), TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    match (head.field_number, op) {
        (1, EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v)))) => a.balance = *v,
        (1, EditOp::Remove) => a.balance = 0,
        (2, EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v)))) => a.nonce = *v,
        (2, EditOp::Remove) => a.nonce = 0,
        (3, EditOp::Set(FieldValue::Bytes(b))) => a.code_hash = b.clone(),
        (3, EditOp::Remove) => a.code_hash = bytes::Bytes::new(),
        (4, EditOp::Set(FieldValue::String(s))) => a.label = s.as_ref().to_owned(),
        (4, EditOp::Remove) => a.label.clear(),
        (n, _) => return Err(TypedError::TypeMismatch(n)),
    }
    Ok(())
}

fn apply_tx(t: &mut TypedTx, steps: &[PathStep], op: &EditOp) -> Result<(), TypedError> {
    let (head, tail) = steps.split_first().ok_or(TypedError::EmptyPath)?;
    if !tail.is_empty() || head.subscript.is_some() {
        return Err(TypedError::TypeMismatch(head.field_number));
    }
    match (head.field_number, op) {
        (1, EditOp::Set(FieldValue::Bytes(b))) => t.hash = b.clone(),
        (1, EditOp::Remove) => t.hash = bytes::Bytes::new(),
        (2, EditOp::Set(FieldValue::String(s))) => t.sender = s.as_ref().to_owned(),
        (2, EditOp::Remove) => t.sender.clear(),
        (3, EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v)))) => t.amount = *v,
        (3, EditOp::Remove) => t.amount = 0,
        (4, EditOp::Set(FieldValue::Bytes(b))) => t.payload = b.clone(),
        (4, EditOp::Remove) => t.payload = bytes::Bytes::new(),
        (n, _) => return Err(TypedError::TypeMismatch(n)),
    }
    Ok(())
}

fn account_from_field_value(fv: &FieldValue) -> Result<TypedAccount, TypedError> {
    let FieldValue::Message(NodeRef::Hot(node)) = fv else {
        return Err(TypedError::TypeMismatch(3));
    };
    let mut acct = TypedAccount::default();
    for (&fnum, v) in node.fields() {
        apply_account(&mut acct, &[PathStep::field(fnum)], &EditOp::Set(v.clone()))?;
    }
    Ok(acct)
}

impl ProtoTree for TypedSnapshot {
    type Error = TypedError;

    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error> {
        let (head, tail) = path.steps().split_first().ok_or(TypedError::EmptyPath)?;
        match head.field_number {
            1 => {
                if head.subscript.is_some() {
                    return Err(TypedError::TypeMismatch(1));
                }
                let Some(ref h) = self.header else {
                    return Ok(None);
                };
                if tail.is_empty() {
                    Ok(Some(ValueView::Message))
                } else {
                    get_header(h, tail)
                }
            }
            2 => match &head.subscript {
                None => {
                    if !tail.is_empty() {
                        return Err(TypedError::TypeMismatch(2));
                    }
                    if self.txs.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(ValueView::Repeated(self.txs.len())))
                    }
                }
                Some(Subscript::Index(idx)) => {
                    let Some(tx) = self.txs.get(*idx) else {
                        return Ok(None);
                    };
                    if tail.is_empty() {
                        Ok(Some(ValueView::Message))
                    } else {
                        get_tx(tx, tail)
                    }
                }
                Some(_) => Err(TypedError::TypeMismatch(2)),
            },
            3 => match &head.subscript {
                None => {
                    if !tail.is_empty() {
                        return Err(TypedError::TypeMismatch(3));
                    }
                    if self.accounts.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(ValueView::Map(self.accounts.len())))
                    }
                }
                Some(Subscript::Key(MapKey::String(k))) => {
                    let Some(acct) = self.accounts.get(k) else {
                        return Ok(None);
                    };
                    if tail.is_empty() {
                        Ok(Some(ValueView::Message))
                    } else {
                        get_account(acct, tail)
                    }
                }
                Some(_) => Err(TypedError::TypeMismatch(3)),
            },
            4 => {
                if !tail.is_empty() || head.subscript.is_some() {
                    return Err(TypedError::TypeMismatch(4));
                }
                if self.extra_data.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(ValueView::Bytes(Cow::Borrowed(&self.extra_data))))
                }
            }
            5 => {
                if !tail.is_empty() || head.subscript.is_some() {
                    return Err(TypedError::TypeMismatch(5));
                }
                if self.tag.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(ValueView::String(Cow::Borrowed(&self.tag))))
                }
            }
            n => Err(TypedError::UnknownField(n)),
        }
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error> {
        let mut next = self.clone();
        for edit in diff.edits() {
            let (head, tail) = edit
                .path
                .steps()
                .split_first()
                .ok_or(TypedError::EmptyPath)?;
            match head.field_number {
                1 => {
                    if tail.is_empty() {
                        match &edit.op {
                            EditOp::Remove => next.header = None,
                            _ => return Err(TypedError::TypeMismatch(1)),
                        }
                    } else {
                        let h = next.header.get_or_insert_with(TypedHeader::default);
                        apply_header(h, tail, &edit.op)?;
                    }
                }
                2 => match &head.subscript {
                    Some(Subscript::Index(idx)) => {
                        if tail.is_empty() {
                            match &edit.op {
                                EditOp::Remove => {
                                    if *idx >= next.txs.len() {
                                        return Err(TypedError::IndexOutOfBounds(*idx));
                                    }
                                    next.txs.remove(*idx);
                                }
                                _ => return Err(TypedError::TypeMismatch(2)),
                            }
                        } else {
                            let tx = next
                                .txs
                                .get_mut(*idx)
                                .ok_or(TypedError::IndexOutOfBounds(*idx))?;
                            apply_tx(tx, tail, &edit.op)?;
                        }
                    }
                    None if matches!(edit.op, EditOp::Remove) => next.txs.clear(),
                    _ => return Err(TypedError::TypeMismatch(2)),
                },
                3 => match &head.subscript {
                    Some(Subscript::Key(MapKey::String(k))) => {
                        if tail.is_empty() {
                            match &edit.op {
                                EditOp::Set(fv) => {
                                    next.accounts
                                        .insert(k.clone(), account_from_field_value(fv)?);
                                }
                                EditOp::Remove => {
                                    next.accounts.remove(k);
                                }
                                _ => return Err(TypedError::TypeMismatch(3)),
                            }
                        } else {
                            let acct = next.accounts.entry(k.clone()).or_default();
                            apply_account(acct, tail, &edit.op)?;
                        }
                    }
                    None if matches!(edit.op, EditOp::Remove) => next.accounts.clear(),
                    _ => return Err(TypedError::TypeMismatch(3)),
                },
                4 => match &edit.op {
                    EditOp::Set(FieldValue::Bytes(b)) => next.extra_data = b.clone(),
                    EditOp::Remove => next.extra_data = bytes::Bytes::new(),
                    _ => return Err(TypedError::TypeMismatch(4)),
                },
                5 => match &edit.op {
                    EditOp::Set(FieldValue::String(s)) => next.tag = s.as_ref().to_owned(),
                    EditOp::Remove => next.tag.clear(),
                    _ => return Err(TypedError::TypeMismatch(5)),
                },
                n => return Err(TypedError::UnknownField(n)),
            }
        }
        Ok(next)
    }
}

// ── FileDescriptorSet builder shared by buffa-descriptor & prost-reflect ─────

fn field(
    name: &str,
    number: i32,
    ty: Type,
    label: Label,
    type_name: Option<&str>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(label as i32),
        r#type: Some(ty as i32),
        type_name: type_name.map(Into::into),
        json_name: Some(name.into()),
        ..Default::default()
    }
}

pub fn build_snapshot_fds_bytes() -> Vec<u8> {
    let header_desc = DescriptorProto {
        name: Some("Header".into()),
        field: vec![
            field("chain_id", 1, Type::Uint64, Label::Optional, None),
            field("height", 2, Type::Uint64, Label::Optional, None),
            field("block_hash", 3, Type::Bytes, Label::Optional, None),
            field("parent_hash", 4, Type::Bytes, Label::Optional, None),
            field("state_root", 5, Type::Bytes, Label::Optional, None),
            field("timestamp", 6, Type::Int64, Label::Optional, None),
            field("proposer", 7, Type::String, Label::Optional, None),
        ],
        ..Default::default()
    };

    let account_desc = DescriptorProto {
        name: Some("Account".into()),
        field: vec![
            field("balance", 1, Type::Uint64, Label::Optional, None),
            field("nonce", 2, Type::Uint64, Label::Optional, None),
            field("code_hash", 3, Type::Bytes, Label::Optional, None),
            field("label", 4, Type::String, Label::Optional, None),
        ],
        ..Default::default()
    };

    let tx_desc = DescriptorProto {
        name: Some("Tx".into()),
        field: vec![
            field("hash", 1, Type::Bytes, Label::Optional, None),
            field("sender", 2, Type::String, Label::Optional, None),
            field("amount", 3, Type::Uint64, Label::Optional, None),
            field("payload", 4, Type::Bytes, Label::Optional, None),
        ],
        ..Default::default()
    };

    let accounts_entry = DescriptorProto {
        name: Some("AccountsEntry".into()),
        field: vec![
            field("key", 1, Type::String, Label::Optional, None),
            field(
                "value",
                2,
                Type::Message,
                Label::Optional,
                Some(".bench.v1.Account"),
            ),
        ],
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };

    let snapshot_desc = DescriptorProto {
        name: Some("Snapshot".into()),
        field: vec![
            field(
                "header",
                1,
                Type::Message,
                Label::Optional,
                Some(".bench.v1.Header"),
            ),
            field(
                "txs",
                2,
                Type::Message,
                Label::Repeated,
                Some(".bench.v1.Tx"),
            ),
            field(
                "accounts",
                3,
                Type::Message,
                Label::Repeated,
                Some(".bench.v1.Snapshot.AccountsEntry"),
            ),
            field("extra_data", 4, Type::Bytes, Label::Optional, None),
            field("tag", 5, Type::String, Label::Optional, None),
        ],
        nested_type: vec![accounts_entry],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("bench/v1/snapshot.proto".into()),
        package: Some("bench.v1".into()),
        syntax: Some("proto3".into()),
        message_type: vec![header_desc, account_desc, tx_desc, snapshot_desc],
        ..Default::default()
    };

    FileDescriptorSet { file: vec![file] }.encode_to_vec()
}

pub fn buffa_snapshot_schema() -> protoarc_wire::ProtoSchema {
    let fds_bytes = build_snapshot_fds_bytes();
    let fds = BuffaFds::decode_from_slice(&fds_bytes).expect("decode buffa FDS");
    let pool = Arc::new(
        buffa_descriptor::DescriptorPool::new(fds).expect("build buffa DescriptorPool"),
    );
    protoarc_wire::ProtoSchema::by_name(pool, "bench.v1.Snapshot")
        .expect("bench.v1.Snapshot in buffa pool")
}

pub fn prost_snapshot_descriptor() -> prost_reflect::MessageDescriptor {
    let fds_bytes = build_snapshot_fds_bytes();
    let pool = prost_reflect::DescriptorPool::decode(fds_bytes.as_slice())
        .expect("build prost DescriptorPool");
    pool.get_message_by_name("bench.v1.Snapshot")
        .expect("bench.v1.Snapshot in prost pool")
}

// ── Deterministic sample snapshot generator ──────────────────────────────────

fn det_bytes(seed: u64, len: usize) -> bytes::Bytes {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let chunk = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&chunk[..take]);
    }
    bytes::Bytes::from(out)
}

pub fn sample_snapshot(
    num_txs: usize,
    num_accounts: usize,
    tx_payload_bytes: usize,
) -> TypedSnapshot {
    let header = TypedHeader {
        chain_id: 42,
        height: 1_000_000,
        block_hash: det_bytes(1, 32),
        parent_hash: det_bytes(2, 32),
        state_root: det_bytes(3, 32),
        timestamp: 1_795_800_000,
        proposer: "validator-alpha-01".into(),
    };

    let mut txs = Vec::with_capacity(num_txs);
    for i in 0..num_txs {
        txs.push(TypedTx {
            hash: det_bytes(100 + i as u64, 32),
            sender: format!("acct_{:04}", i % num_accounts.max(1)),
            amount: 100 + (i as u64) * 7,
            payload: det_bytes(10_000 + i as u64, tx_payload_bytes),
        });
    }

    let mut accounts = BTreeMap::new();
    for i in 0..num_accounts {
        accounts.insert(
            format!("acct_{i:04}"),
            TypedAccount {
                balance: 50_000 + (i as u64) * 1_000,
                nonce: (i as u64) + 1,
                code_hash: det_bytes(20_000 + i as u64, 32),
                label: format!("Account #{i}"),
            },
        );
    }

    TypedSnapshot {
        header: Some(header),
        txs,
        accounts,
        extra_data: det_bytes(99_999, 4096),
        tag: "epoch-05-baseline".into(),
    }
}
