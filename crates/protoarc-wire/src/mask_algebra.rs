// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.6 Open 4-Class Mask Algebra Engine (`protoarc/mask_algebra.proto`).
//!
//! Provides:
//! - Extraction of `[(protoarc.algebra) = ...]` (`50402`) field options from `FileDescriptorSet`
//! - Tier 1 native product composition over Protobuf annotation messages (`ADD_I64`,
//!   `ADD_I64_VEC`, `ZSET_BYTES`, `MIN_U64`, `MAX_U64`, `BITSET_OR`, `SET_UNION`,
//!   `SATURATING_ADD_U64`)
//! - Tier 2 open custom combiner registry (`CustomAlgebraRegistry`), schema-driven `(a, b, c)`
//!   algebraic law verifier (`verify_algebra_laws`), and canonical deterministic fold order
//! - Schema-driven positive expansion (`expand_positive_region`) converting finite message-level
//!   Möbius exclusions into positive field paths while preserving open-collection exclusions as
//!   guarded `RegionMask` entries.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorSet,
};
use buffa_descriptor::{
    DescriptorPool, FieldKind as DescFieldKind, MessageDescriptor, SingularKind,
};
use bytes::Bytes;
use protoarc_rule::{FieldPath, HasherAlg, MapKey, PathStep, RedactionMode, Scalar, TreeHash};
use protoarc_tree::{FieldValue, ProtoArc, ProtoNode, RegionMask, Sha256Alg};
use thiserror::Error;

use crate::proto::{
    AlgebraClass as ProtoAlgebraClass, BuiltinAlgebra as ProtoBuiltinAlgebra,
    CustomAlgebraSpec as ProtoCustomAlgebraSpec, FieldAlgebraOptions,
    field_algebra_options::Algebra as FieldAlgebraOneof,
};

/// Extension field number of `protoarc.algebra` on `google.protobuf.FieldOptions`.
pub const ALGEBRA_FIELD_OPTION_TAG: u32 = 50_402;

/// Algebraic class of a field combiner or composed product annotation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlgebraClass {
    CommutativeMonoid,
    JoinSemilattice,
    Lattice,
    AbelianGroup,
}

impl AlgebraClass {
    /// Convert from the generated protobuf enum.
    pub fn from_proto(p: ProtoAlgebraClass) -> Option<Self> {
        match p {
            ProtoAlgebraClass::ALGEBRA_CLASS_UNSPECIFIED => None,
            ProtoAlgebraClass::COMMUTATIVE_MONOID => Some(Self::CommutativeMonoid),
            ProtoAlgebraClass::JOIN_SEMILATTICE => Some(Self::JoinSemilattice),
            ProtoAlgebraClass::LATTICE => Some(Self::Lattice),
            ProtoAlgebraClass::ABELIAN_GROUP => Some(Self::AbelianGroup),
        }
    }

    /// Greatest lower bound of two classes in the product-composition hierarchy:
    /// - `AbelianGroup × AbelianGroup = AbelianGroup`
    /// - `Lattice × Lattice = Lattice`
    /// - `{JoinSemilattice, Lattice} × {JoinSemilattice, Lattice} = JoinSemilattice`
    /// - any mixed or monoid factor degrades to `CommutativeMonoid`.
    pub fn compose(self, other: Self) -> Self {
        use AlgebraClass::*;
        match (self, other) {
            (AbelianGroup, AbelianGroup) => AbelianGroup,
            (Lattice, Lattice) => Lattice,
            (JoinSemilattice | Lattice, JoinSemilattice | Lattice) => JoinSemilattice,
            _ => CommutativeMonoid,
        }
    }
}

/// Tier 1 built-in combiner specification for a single protobuf field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinFieldAlgebra {
    AddI64,
    AddI64Vec,
    ZSetBytes,
    MinU64,
    MaxU64,
    BitsetOr,
    SetUnion,
    SaturatingAddU64 { cap: u64 },
}

impl BuiltinFieldAlgebra {
    /// Intrinsic algebraic class proved by construction.
    pub const fn algebra_class(self) -> AlgebraClass {
        match self {
            Self::AddI64 | Self::AddI64Vec | Self::ZSetBytes => AlgebraClass::AbelianGroup,
            Self::MinU64 | Self::MaxU64 | Self::BitsetOr | Self::SetUnion => AlgebraClass::Lattice,
            Self::SaturatingAddU64 { .. } => AlgebraClass::CommutativeMonoid,
        }
    }

    /// Convert from generated `BuiltinAlgebra` enum + optional `saturation_cap`.
    pub fn from_proto(b: ProtoBuiltinAlgebra, saturation_cap: u64) -> Option<Self> {
        match b {
            ProtoBuiltinAlgebra::BUILTIN_ALGEBRA_UNSPECIFIED => None,
            ProtoBuiltinAlgebra::ADD_I64 => Some(Self::AddI64),
            ProtoBuiltinAlgebra::ADD_I64_VEC => Some(Self::AddI64Vec),
            ProtoBuiltinAlgebra::ZSET_BYTES => Some(Self::ZSetBytes),
            ProtoBuiltinAlgebra::MIN_U64 => Some(Self::MinU64),
            ProtoBuiltinAlgebra::MAX_U64 => Some(Self::MaxU64),
            ProtoBuiltinAlgebra::BITSET_OR => Some(Self::BitsetOr),
            ProtoBuiltinAlgebra::SET_UNION => Some(Self::SetUnion),
            ProtoBuiltinAlgebra::SATURATING_ADD_U64 => Some(Self::SaturatingAddU64 {
                cap: if saturation_cap == 0 {
                    u64::MAX
                } else {
                    saturation_cap
                },
            }),
        }
    }
}

/// Resolved combiner rule for a single field in a [`ProductAlgebraPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldAlgebraRule {
    Builtin(BuiltinFieldAlgebra),
    Custom {
        class: AlgebraClass,
        combine_digest: Vec<u8>,
        negate_digest: Option<Vec<u8>>,
        meet_digest: Option<Vec<u8>>,
        identity_bytes: Vec<u8>,
    },
}

impl FieldAlgebraRule {
    pub fn algebra_class(&self) -> AlgebraClass {
        match self {
            Self::Builtin(b) => b.algebra_class(),
            Self::Custom { class, .. } => *class,
        }
    }
}

/// Compiled product-algebra plan for a Protobuf annotation message schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductAlgebraPlan {
    pub message_name: String,
    pub fields: BTreeMap<u32, FieldAlgebraRule>,
}

impl ProductAlgebraPlan {
    pub fn new(message_name: impl Into<String>) -> Self {
        Self {
            message_name: message_name.into(),
            fields: BTreeMap::new(),
        }
    }

    pub fn with_builtin(mut self, field_number: u32, builtin: BuiltinFieldAlgebra) -> Self {
        self.fields
            .insert(field_number, FieldAlgebraRule::Builtin(builtin));
        self
    }

    pub fn with_custom(
        mut self,
        field_number: u32,
        class: AlgebraClass,
        combine_digest: Vec<u8>,
        negate_digest: Option<Vec<u8>>,
        meet_digest: Option<Vec<u8>>,
        identity_bytes: Vec<u8>,
    ) -> Self {
        self.fields.insert(
            field_number,
            FieldAlgebraRule::Custom {
                class,
                combine_digest,
                negate_digest,
                meet_digest,
                identity_bytes,
            },
        );
        self
    }

    /// Composed algebraic class of this product message (empty product is `AbelianGroup`).
    pub fn product_class(&self) -> AlgebraClass {
        let mut iter = self.fields.values().map(FieldAlgebraRule::algebra_class);
        let Some(first) = iter.next() else {
            return AlgebraClass::AbelianGroup;
        };
        iter.fold(first, AlgebraClass::compose)
    }
}

/// Errors returned by the ProtoArc 0.6 open mask algebra engine.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MaskAlgebraError {
    #[error("message `{0}` not found in FileDescriptorSet")]
    MessageNotFound(String),
    #[error("invalid algebra field option on field {field_number}: {reason}")]
    InvalidFieldOption { field_number: u32, reason: String },
    #[error("field {field_number} does not match expected type for combiner {combiner}")]
    FieldTypeMismatch {
        field_number: u32,
        combiner: &'static str,
    },
    #[error("operation `{op}` requires `{required:?}`, but plan has class `{actual:?}`")]
    UnsupportedClassOp {
        op: &'static str,
        required: AlgebraClass,
        actual: AlgebraClass,
    },
    #[error("custom combiner digest not registered: {0}")]
    UnknownCustomCombiner(String),
    #[error("custom combiner error: {0}")]
    CustomCombinerFailed(String),
}

// ── Descriptor Extraction (`50402`) ─────────────────────────────────────────

/// Decode `[(protoarc.algebra) = ...]` (`50402`) from a `FieldDescriptorProto`'s options.
pub fn extract_field_algebra_options(f: &FieldDescriptorProto) -> Option<FieldAlgebraOptions> {
    let opts = f.options.as_option()?;
    let wire = opts.encode_to_vec();
    let mut pos = 0usize;
    let mut found = None;
    while pos < wire.len() {
        let key = read_varint(&wire, &mut pos)?;
        let field_no = u32::try_from(key >> 3).ok()?;
        let wire_type = (key & 0x7) as u8;
        match wire_type {
            0 => {
                let _ = read_varint(&wire, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > wire.len() {
                    return None;
                }
            }
            2 => {
                let len = usize::try_from(read_varint(&wire, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > wire.len() {
                    return None;
                }
                if field_no == ALGEBRA_FIELD_OPTION_TAG
                    && let Ok(parsed) = FieldAlgebraOptions::decode_from_slice(&wire[pos..end])
                {
                    found = Some(parsed);
                }
                pos = end;
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > wire.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    found
}

/// Extract a [`ProductAlgebraPlan`] for `message_full_name` from a `FileDescriptorSet`.
pub fn extract_message_algebra_plan(
    fds: &FileDescriptorSet,
    message_full_name: &str,
) -> Result<ProductAlgebraPlan, MaskAlgebraError> {
    let mut index: BTreeMap<String, DescriptorProto> = BTreeMap::new();
    for file in &fds.file {
        let pkg = file.package.as_deref().unwrap_or("");
        let prefix = if pkg.is_empty() {
            String::new()
        } else {
            format!(".{pkg}")
        };
        for msg in &file.message_type {
            collect_messages(&prefix, msg, &mut index);
        }
    }
    let lookup = if message_full_name.starts_with('.') {
        message_full_name.to_string()
    } else {
        format!(".{message_full_name}")
    };
    let msg = index
        .get(&lookup)
        .ok_or_else(|| MaskAlgebraError::MessageNotFound(message_full_name.to_string()))?;

    let mut plan = ProductAlgebraPlan::new(lookup.trim_start_matches('.'));
    for f in &msg.field {
        let Some(num) = f.number else { continue };
        let Ok(field_number) = u32::try_from(num) else {
            continue;
        };
        let Some(opts) = extract_field_algebra_options(f) else {
            continue;
        };
        let rule = rule_from_field_options(field_number, &opts)?;
        plan.fields.insert(field_number, rule);
    }
    Ok(plan)
}

fn rule_from_field_options(
    field_number: u32,
    opts: &FieldAlgebraOptions,
) -> Result<FieldAlgebraRule, MaskAlgebraError> {
    let cap = opts.saturation_cap.unwrap_or(0);
    match opts.algebra.as_ref() {
        Some(FieldAlgebraOneof::Builtin(b_enum)) => {
            let b = b_enum
                .as_known()
                .and_then(|v| BuiltinFieldAlgebra::from_proto(v, cap))
                .ok_or_else(|| MaskAlgebraError::InvalidFieldOption {
                    field_number,
                    reason: "unspecified or unknown BuiltinAlgebra".into(),
                })?;
            Ok(FieldAlgebraRule::Builtin(b))
        }
        Some(FieldAlgebraOneof::Custom(c)) => {
            let class = c
                .algebra_class
                .and_then(|v| v.as_known())
                .and_then(AlgebraClass::from_proto)
                .ok_or_else(|| MaskAlgebraError::InvalidFieldOption {
                    field_number,
                    reason: "missing or unspecified CustomAlgebraSpec.algebra_class".into(),
                })?;
            let combine_digest = c.combine_digest.clone().unwrap_or_default();
            if combine_digest.is_empty() {
                return Err(MaskAlgebraError::InvalidFieldOption {
                    field_number,
                    reason: "empty CustomAlgebraSpec.combine_digest".into(),
                });
            }
            let negate_digest = c.negate_digest.clone().filter(|d| !d.is_empty());
            let meet_digest = c.meet_digest.clone().filter(|d| !d.is_empty());
            if class == AlgebraClass::AbelianGroup && negate_digest.is_none() {
                return Err(MaskAlgebraError::InvalidFieldOption {
                    field_number,
                    reason: "ABELIAN_GROUP requires negate_digest".into(),
                });
            }
            if class == AlgebraClass::Lattice && meet_digest.is_none() {
                return Err(MaskAlgebraError::InvalidFieldOption {
                    field_number,
                    reason: "LATTICE requires meet_digest".into(),
                });
            }
            Ok(FieldAlgebraRule::Custom {
                class,
                combine_digest,
                negate_digest,
                meet_digest,
                identity_bytes: c.identity_bytes.clone().unwrap_or_default(),
            })
        }
        None => Err(MaskAlgebraError::InvalidFieldOption {
            field_number,
            reason: "FieldAlgebraOptions has neither builtin nor custom set".into(),
        }),
    }
}

fn collect_messages(
    prefix: &str,
    msg: &DescriptorProto,
    out: &mut BTreeMap<String, DescriptorProto>,
) {
    let name = msg.name.as_deref().unwrap_or("");
    let full = format!("{prefix}.{name}");
    out.insert(full.clone(), msg.clone());
    for nested in &msg.nested_type {
        collect_messages(&full, nested, out);
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7f) as u64).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

// ── Tier 2 Open Custom Combiner Registry & Law Verifier ─────────────────────

/// Pure binary combiner function operating on canonical byte encodings.
pub type BinaryCombinerFn =
    Arc<dyn Fn(&[u8], &[u8]) -> Result<Vec<u8>, MaskAlgebraError> + Send + Sync>;

/// Pure unary negation function operating on canonical byte encodings.
pub type UnaryNegateFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, MaskAlgebraError> + Send + Sync>;

/// Registered Tier 2 custom combiner pinned by `combine_digest`.
#[derive(Clone)]
pub struct RegisteredCustomAlgebra {
    pub class: AlgebraClass,
    pub combine_digest: Vec<u8>,
    pub identity_bytes: Vec<u8>,
    pub combine: BinaryCombinerFn,
    pub negate: Option<UnaryNegateFn>,
    pub meet: Option<BinaryCombinerFn>,
}

/// Registry mapping digest-pinned `CustomAlgebraSpec.combine_digest` values to pure Rust/Wasm/CEL
/// host evaluators.
#[derive(Default, Clone)]
pub struct CustomAlgebraRegistry {
    by_digest: BTreeMap<Vec<u8>, RegisteredCustomAlgebra>,
}

impl CustomAlgebraRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a pure custom algebra combiner under its `combine_digest`.
    pub fn register(&mut self, entry: RegisteredCustomAlgebra) {
        self.by_digest.insert(entry.combine_digest.clone(), entry);
    }

    /// Look up a registered custom algebra by `combine_digest`.
    pub fn get(&self, combine_digest: &[u8]) -> Option<&RegisteredCustomAlgebra> {
        self.by_digest.get(combine_digest)
    }

    /// Build a [`ProtoCustomAlgebraSpec`] descriptor message from a registered entry.
    pub fn to_proto_spec(
        entry: &RegisteredCustomAlgebra,
        law_proof_digest: Option<Vec<u8>>,
    ) -> ProtoCustomAlgebraSpec {
        ProtoCustomAlgebraSpec {
            algebra_class: Some(match entry.class {
                AlgebraClass::CommutativeMonoid => ProtoAlgebraClass::COMMUTATIVE_MONOID.into(),
                AlgebraClass::JoinSemilattice => ProtoAlgebraClass::JOIN_SEMILATTICE.into(),
                AlgebraClass::Lattice => ProtoAlgebraClass::LATTICE.into(),
                AlgebraClass::AbelianGroup => ProtoAlgebraClass::ABELIAN_GROUP.into(),
            }),
            combine_digest: Some(entry.combine_digest.clone()),
            identity_bytes: Some(entry.identity_bytes.clone()),
            law_proof_digest,
            ..Default::default()
        }
    }
}

/// Law violation counterexample emitted by [`verify_algebra_laws`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("algebra law `{law}` violated (lhs={lhs:?}, rhs={rhs:?})")]
pub struct LawViolation {
    pub law: &'static str,
    pub samples: Vec<Vec<u8>>,
    pub lhs: Vec<u8>,
    pub rhs: Vec<u8>,
}

/// Receipt proving a custom combiner passed all algebraic laws over the tested sample corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawVerificationReceipt {
    pub class: AlgebraClass,
    pub pairs_checked: usize,
    pub triples_checked: usize,
    pub receipt_digest: TreeHash,
}

/// Exhaustively verify the algebraic laws required by `entry.class` across every sample, pair,
/// and triple in `samples`:
/// - Identity (`combine(a, id) == a` and `combine(id, a) == a`)
/// - Commutativity (`combine(a, b) == combine(b, a)`)
/// - Associativity (`combine(combine(a, b), c) == combine(a, combine(b, c))`)
/// - Idempotence (`combine(a, a) == a`, for `JoinSemilattice` and `Lattice`)
/// - Meet laws + Absorption (`combine(a, meet(a, b)) == a`, `meet(a, combine(a, b)) == a`, for `Lattice`)
/// - Inverse (`combine(a, negate(a)) == id`, for `AbelianGroup`)
pub fn verify_algebra_laws(
    entry: &RegisteredCustomAlgebra,
    samples: &[Vec<u8>],
) -> Result<LawVerificationReceipt, Result<LawViolation, MaskAlgebraError>> {
    let mut full_samples = Vec::with_capacity(samples.len() + 1);
    full_samples.push(entry.identity_bytes.clone());
    for s in samples {
        if !full_samples.contains(s) {
            full_samples.push(s.clone());
        }
    }

    let id = &entry.identity_bytes;
    let mut pairs_checked = 0usize;
    let mut triples_checked = 0usize;

    for a in &full_samples {
        // Identity
        let aid = (entry.combine)(a, id).map_err(Err)?;
        if aid != *a {
            return Err(Ok(LawViolation {
                law: "right_identity",
                samples: vec![a.clone(), id.clone()],
                lhs: aid,
                rhs: a.clone(),
            }));
        }
        let ida = (entry.combine)(id, a).map_err(Err)?;
        if ida != *a {
            return Err(Ok(LawViolation {
                law: "left_identity",
                samples: vec![id.clone(), a.clone()],
                lhs: ida,
                rhs: a.clone(),
            }));
        }

        // Idempotence (JoinSemilattice, Lattice)
        if matches!(
            entry.class,
            AlgebraClass::JoinSemilattice | AlgebraClass::Lattice
        ) {
            let aa = (entry.combine)(a, a).map_err(Err)?;
            if aa != *a {
                return Err(Ok(LawViolation {
                    law: "idempotence",
                    samples: vec![a.clone()],
                    lhs: aa,
                    rhs: a.clone(),
                }));
            }
        }

        // Inverse (AbelianGroup)
        if entry.class == AlgebraClass::AbelianGroup {
            let neg_fn = entry.negate.as_ref().ok_or_else(|| {
                Err(MaskAlgebraError::CustomCombinerFailed(
                    "missing negate".into(),
                ))
            })?;
            let neg_a = neg_fn(a).map_err(Err)?;
            let sum = (entry.combine)(a, &neg_a).map_err(Err)?;
            if sum != *id {
                return Err(Ok(LawViolation {
                    law: "inverse",
                    samples: vec![a.clone(), neg_a],
                    lhs: sum,
                    rhs: id.clone(),
                }));
            }
        }
    }

    for a in &full_samples {
        for b in &full_samples {
            pairs_checked += 1;
            let ab = (entry.combine)(a, b).map_err(Err)?;
            let ba = (entry.combine)(b, a).map_err(Err)?;
            if ab != ba {
                return Err(Ok(LawViolation {
                    law: "commutativity",
                    samples: vec![a.clone(), b.clone()],
                    lhs: ab,
                    rhs: ba,
                }));
            }

            if entry.class == AlgebraClass::Lattice {
                let meet_fn = entry.meet.as_ref().ok_or_else(|| {
                    Err(MaskAlgebraError::CustomCombinerFailed(
                        "missing meet for Lattice".into(),
                    ))
                })?;
                let mab = meet_fn(a, b).map_err(Err)?;
                let mba = meet_fn(b, a).map_err(Err)?;
                if mab != mba {
                    return Err(Ok(LawViolation {
                        law: "meet_commutativity",
                        samples: vec![a.clone(), b.clone()],
                        lhs: mab,
                        rhs: mba,
                    }));
                }
                let abs1 = (entry.combine)(a, &mab).map_err(Err)?;
                if abs1 != *a {
                    return Err(Ok(LawViolation {
                        law: "absorption_join_meet",
                        samples: vec![a.clone(), b.clone()],
                        lhs: abs1,
                        rhs: a.clone(),
                    }));
                }
                let abs2 = meet_fn(a, &ab).map_err(Err)?;
                if abs2 != *a {
                    return Err(Ok(LawViolation {
                        law: "absorption_meet_join",
                        samples: vec![a.clone(), b.clone()],
                        lhs: abs2,
                        rhs: a.clone(),
                    }));
                }
            }
        }
    }

    for a in &full_samples {
        for b in &full_samples {
            let ab = (entry.combine)(a, b).map_err(Err)?;
            for c in &full_samples {
                triples_checked += 1;
                let ab_c = (entry.combine)(&ab, c).map_err(Err)?;
                let bc = (entry.combine)(b, c).map_err(Err)?;
                let a_bc = (entry.combine)(a, &bc).map_err(Err)?;
                if ab_c != a_bc {
                    return Err(Ok(LawViolation {
                        law: "associativity",
                        samples: vec![a.clone(), b.clone(), c.clone()],
                        lhs: ab_c,
                        rhs: a_bc,
                    }));
                }
                if entry.class == AlgebraClass::Lattice
                    && let Some(meet_fn) = entry.meet.as_ref()
                {
                    let mab = meet_fn(a, b).map_err(Err)?;
                    let mab_c = meet_fn(&mab, c).map_err(Err)?;
                    let mbc = meet_fn(b, c).map_err(Err)?;
                    let a_mbc = meet_fn(a, &mbc).map_err(Err)?;
                    if mab_c != a_mbc {
                        return Err(Ok(LawViolation {
                            law: "meet_associativity",
                            samples: vec![a.clone(), b.clone(), c.clone()],
                            lhs: mab_c,
                            rhs: a_mbc,
                        }));
                    }
                }
            }
        }
    }

    let sha = Sha256Alg::new();
    let pairs_b = (pairs_checked as u64).to_le_bytes();
    let triples_b = (triples_checked as u64).to_le_bytes();
    let class_b = [entry.class as u8];
    let receipt_digest = sha.hash_parts(&[
        b"protoarc.algebra.law_receipt.v1",
        &entry.combine_digest,
        &class_b,
        &pairs_b,
        &triples_b,
    ]);

    Ok(LawVerificationReceipt {
        class: entry.class,
        pairs_checked,
        triples_checked,
        receipt_digest,
    })
}

/// Fold a slice of encoded annotations using `entry.combine` in canonical lexicographical byte
/// order so peers always agree bit-for-bit on the fold result regardless of arrival order.
pub fn fold_canonical(
    entry: &RegisteredCustomAlgebra,
    items: &[Vec<u8>],
) -> Result<Vec<u8>, MaskAlgebraError> {
    let mut sorted: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let mut acc = entry.identity_bytes.clone();
    for item in sorted {
        acc = (entry.combine)(&acc, item)?;
    }
    Ok(acc)
}

// ── Tier 1 + Tier 2 Product Composition Engine over ProtoArc Messages ───────

/// Executes product-composed `combine`, `negate`, and `meet` over hot [`ProtoArc`] annotation
/// messages according to a [`ProductAlgebraPlan`] and optional [`CustomAlgebraRegistry`].
pub struct ProductAlgebraEngine<'a> {
    plan: &'a ProductAlgebraPlan,
    custom: &'a CustomAlgebraRegistry,
}

impl<'a> ProductAlgebraEngine<'a> {
    pub fn new(plan: &'a ProductAlgebraPlan, custom: &'a CustomAlgebraRegistry) -> Self {
        Self { plan, custom }
    }

    /// Identity (empty) annotation message.
    pub fn zero(&self) -> ProtoArc {
        ProtoArc::empty(RedactionMode::PlainHash)
    }

    /// Combine two product annotation [`ProtoArc`] messages field-by-field.
    pub fn combine(&self, a: &ProtoArc, b: &ProtoArc) -> Result<ProtoArc, MaskAlgebraError> {
        let na = a.root();
        let nb = b.root();
        let mut out_fields = BTreeMap::new();
        for (&fnum, rule) in &self.plan.fields {
            let va = na.get_field(fnum);
            let vb = nb.get_field(fnum);
            if va.is_none() && vb.is_none() {
                continue;
            }
            if let Some(merged) = self.combine_field(fnum, rule, va, vb)? {
                out_fields.insert(fnum, merged);
            }
        }
        Ok(ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            out_fields,
            Vec::new(),
        ))))
    }

    /// Negate an `AbelianGroup` product annotation message field-by-field.
    pub fn negate(&self, a: &ProtoArc) -> Result<ProtoArc, MaskAlgebraError> {
        let actual = self.plan.product_class();
        if actual != AlgebraClass::AbelianGroup {
            return Err(MaskAlgebraError::UnsupportedClassOp {
                op: "negate",
                required: AlgebraClass::AbelianGroup,
                actual,
            });
        }
        let na = a.root();
        let mut out_fields = BTreeMap::new();
        for (&fnum, rule) in &self.plan.fields {
            let Some(va) = na.get_field(fnum) else {
                continue;
            };
            if let Some(neg) = self.negate_field(fnum, rule, va)? {
                out_fields.insert(fnum, neg);
            }
        }
        Ok(ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            out_fields,
            Vec::new(),
        ))))
    }

    /// Compute greatest lower bound (`meet`) of two `Lattice` product annotation messages.
    pub fn meet(&self, a: &ProtoArc, b: &ProtoArc) -> Result<ProtoArc, MaskAlgebraError> {
        let actual = self.plan.product_class();
        if actual != AlgebraClass::Lattice {
            return Err(MaskAlgebraError::UnsupportedClassOp {
                op: "meet",
                required: AlgebraClass::Lattice,
                actual,
            });
        }
        let na = a.root();
        let nb = b.root();
        let mut out_fields = BTreeMap::new();
        for (&fnum, rule) in &self.plan.fields {
            let (Some(va), Some(vb)) = (na.get_field(fnum), nb.get_field(fnum)) else {
                continue;
            };
            if let Some(m) = self.meet_field(fnum, rule, va, vb)? {
                out_fields.insert(fnum, m);
            }
        }
        Ok(ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            out_fields,
            Vec::new(),
        ))))
    }

    fn combine_field(
        &self,
        fnum: u32,
        rule: &FieldAlgebraRule,
        va: Option<&FieldValue>,
        vb: Option<&FieldValue>,
    ) -> Result<Option<FieldValue>, MaskAlgebraError> {
        match rule {
            FieldAlgebraRule::Builtin(b) => match b {
                BuiltinFieldAlgebra::AddI64 => {
                    let xa = extract_i64(fnum, "ADD_I64", va)?;
                    let xb = extract_i64(fnum, "ADD_I64", vb)?;
                    let sum = xa.wrapping_add(xb);
                    Ok((sum != 0).then_some(FieldValue::Scalar(Scalar::Int64(sum))))
                }
                BuiltinFieldAlgebra::AddI64Vec => {
                    let xa = extract_i64_vec(fnum, va)?;
                    let xb = extract_i64_vec(fnum, vb)?;
                    let len = xa.len().max(xb.len());
                    let mut out = vec![0i64; len];
                    for (i, &v) in xa.iter().enumerate() {
                        out[i] = out[i].wrapping_add(v);
                    }
                    for (i, &v) in xb.iter().enumerate() {
                        out[i] = out[i].wrapping_add(v);
                    }
                    while out.last() == Some(&0) {
                        out.pop();
                    }
                    if out.is_empty() {
                        Ok(None)
                    } else {
                        let vals: Vec<FieldValue> = out
                            .into_iter()
                            .map(|v| FieldValue::Scalar(Scalar::Int64(v)))
                            .collect();
                        Ok(Some(FieldValue::Repeated(Arc::from(vals))))
                    }
                }
                BuiltinFieldAlgebra::ZSetBytes => {
                    let mut map = extract_zset_map(fnum, va)?;
                    for (k, w) in extract_zset_map(fnum, vb)? {
                        let next = map.get(&k).copied().unwrap_or(0).wrapping_add(w);
                        if next == 0 {
                            map.remove(&k);
                        } else {
                            map.insert(k, next);
                        }
                    }
                    if map.is_empty() {
                        Ok(None)
                    } else {
                        let fv_map: BTreeMap<MapKey, FieldValue> = map
                            .into_iter()
                            .map(|(k, w)| (k, FieldValue::Scalar(Scalar::Int64(w))))
                            .collect();
                        Ok(Some(FieldValue::Map(Arc::new(fv_map))))
                    }
                }
                BuiltinFieldAlgebra::MinU64 => {
                    let xa = extract_opt_u64(fnum, "MIN_U64", va)?;
                    let xb = extract_opt_u64(fnum, "MIN_U64", vb)?;
                    let m = match (xa, xb) {
                        (None, y) => y,
                        (x, None) => x,
                        (Some(x), Some(y)) => Some(x.min(y)),
                    };
                    Ok(m.map(|v| FieldValue::Scalar(Scalar::Uint64(v))))
                }
                BuiltinFieldAlgebra::MaxU64 => {
                    let xa = extract_opt_u64(fnum, "MAX_U64", va)?.unwrap_or(0);
                    let xb = extract_opt_u64(fnum, "MAX_U64", vb)?.unwrap_or(0);
                    let m = xa.max(xb);
                    Ok((m != 0).then_some(FieldValue::Scalar(Scalar::Uint64(m))))
                }
                BuiltinFieldAlgebra::BitsetOr => {
                    let xa = extract_bytes(fnum, "BITSET_OR", va)?;
                    let xb = extract_bytes(fnum, "BITSET_OR", vb)?;
                    let len = xa.len().max(xb.len());
                    let mut out = vec![0u8; len];
                    for (i, &byte) in xa.iter().enumerate() {
                        out[i] |= byte;
                    }
                    for (i, &byte) in xb.iter().enumerate() {
                        out[i] |= byte;
                    }
                    while out.last() == Some(&0) {
                        out.pop();
                    }
                    Ok((!out.is_empty()).then_some(FieldValue::Bytes(Bytes::from(out))))
                }
                BuiltinFieldAlgebra::SetUnion => {
                    let mut set = extract_string_set(fnum, va)?;
                    set.extend(extract_string_set(fnum, vb)?);
                    if set.is_empty() {
                        Ok(None)
                    } else {
                        let vals: Vec<FieldValue> = set
                            .into_iter()
                            .map(|s| FieldValue::String(Arc::from(s.as_str())))
                            .collect();
                        Ok(Some(FieldValue::Repeated(Arc::from(vals))))
                    }
                }
                BuiltinFieldAlgebra::SaturatingAddU64 { cap } => {
                    let xa = extract_opt_u64(fnum, "SATURATING_ADD_U64", va)?.unwrap_or(0);
                    let xb = extract_opt_u64(fnum, "SATURATING_ADD_U64", vb)?.unwrap_or(0);
                    let sum = xa.saturating_add(xb).min(*cap);
                    Ok((sum != 0).then_some(FieldValue::Scalar(Scalar::Uint64(sum))))
                }
            },
            FieldAlgebraRule::Custom {
                combine_digest,
                identity_bytes,
                ..
            } => {
                let reg = self.custom.get(combine_digest).ok_or_else(|| {
                    MaskAlgebraError::UnknownCustomCombiner(format!("{combine_digest:02x?}"))
                })?;
                let ba = extract_bytes_or_default(fnum, va, identity_bytes)?;
                let bb = extract_bytes_or_default(fnum, vb, identity_bytes)?;
                let merged = (reg.combine)(ba, bb)?;
                if merged == *identity_bytes || merged.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(FieldValue::Bytes(Bytes::from(merged))))
                }
            }
        }
    }

    fn negate_field(
        &self,
        fnum: u32,
        rule: &FieldAlgebraRule,
        va: &FieldValue,
    ) -> Result<Option<FieldValue>, MaskAlgebraError> {
        match rule {
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::AddI64) => {
                let x = extract_i64(fnum, "ADD_I64", Some(va))?;
                let n = x.wrapping_neg();
                Ok((n != 0).then_some(FieldValue::Scalar(Scalar::Int64(n))))
            }
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::AddI64Vec) => {
                let mut v = extract_i64_vec(fnum, Some(va))?;
                for x in &mut v {
                    *x = x.wrapping_neg();
                }
                while v.last() == Some(&0) {
                    v.pop();
                }
                if v.is_empty() {
                    Ok(None)
                } else {
                    let vals: Vec<FieldValue> = v
                        .into_iter()
                        .map(|x| FieldValue::Scalar(Scalar::Int64(x)))
                        .collect();
                    Ok(Some(FieldValue::Repeated(Arc::from(vals))))
                }
            }
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::ZSetBytes) => {
                let map = extract_zset_map(fnum, Some(va))?;
                let mut out = BTreeMap::new();
                for (k, w) in map {
                    let nw = w.wrapping_neg();
                    if nw != 0 {
                        out.insert(k, FieldValue::Scalar(Scalar::Int64(nw)));
                    }
                }
                Ok((!out.is_empty()).then_some(FieldValue::Map(Arc::new(out))))
            }
            FieldAlgebraRule::Custom {
                combine_digest,
                identity_bytes,
                ..
            } => {
                let reg = self.custom.get(combine_digest).ok_or_else(|| {
                    MaskAlgebraError::UnknownCustomCombiner(format!("{combine_digest:02x?}"))
                })?;
                let neg_fn = reg.negate.as_ref().ok_or_else(|| {
                    MaskAlgebraError::CustomCombinerFailed("missing negate function".into())
                })?;
                let ba = extract_bytes_or_default(fnum, Some(va), identity_bytes)?;
                let neg = neg_fn(ba)?;
                if neg == *identity_bytes || neg.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(FieldValue::Bytes(Bytes::from(neg))))
                }
            }
            _ => Err(MaskAlgebraError::UnsupportedClassOp {
                op: "negate",
                required: AlgebraClass::AbelianGroup,
                actual: rule.algebra_class(),
            }),
        }
    }

    fn meet_field(
        &self,
        fnum: u32,
        rule: &FieldAlgebraRule,
        va: &FieldValue,
        vb: &FieldValue,
    ) -> Result<Option<FieldValue>, MaskAlgebraError> {
        match rule {
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::MinU64) => {
                let xa = extract_opt_u64(fnum, "MIN_U64", Some(va))?;
                let xb = extract_opt_u64(fnum, "MIN_U64", Some(vb))?;
                Ok(match (xa, xb) {
                    (Some(x), Some(y)) => Some(FieldValue::Scalar(Scalar::Uint64(x.max(y)))),
                    _ => None,
                })
            }
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::MaxU64) => {
                let xa = extract_opt_u64(fnum, "MAX_U64", Some(va))?.unwrap_or(0);
                let xb = extract_opt_u64(fnum, "MAX_U64", Some(vb))?.unwrap_or(0);
                let m = xa.min(xb);
                Ok((m != 0).then_some(FieldValue::Scalar(Scalar::Uint64(m))))
            }
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::BitsetOr) => {
                let xa = extract_bytes(fnum, "BITSET_OR", Some(va))?;
                let xb = extract_bytes(fnum, "BITSET_OR", Some(vb))?;
                let len = xa.len().min(xb.len());
                let mut out: Vec<u8> = (0..len).map(|i| xa[i] & xb[i]).collect();
                while out.last() == Some(&0) {
                    out.pop();
                }
                Ok((!out.is_empty()).then_some(FieldValue::Bytes(Bytes::from(out))))
            }
            FieldAlgebraRule::Builtin(BuiltinFieldAlgebra::SetUnion) => {
                let sa = extract_string_set(fnum, Some(va))?;
                let sb = extract_string_set(fnum, Some(vb))?;
                let inter: Vec<FieldValue> = sa
                    .intersection(&sb)
                    .map(|s| FieldValue::String(Arc::from(s.as_str())))
                    .collect();
                Ok((!inter.is_empty()).then_some(FieldValue::Repeated(Arc::from(inter))))
            }
            FieldAlgebraRule::Custom {
                combine_digest,
                identity_bytes,
                ..
            } => {
                let reg = self.custom.get(combine_digest).ok_or_else(|| {
                    MaskAlgebraError::UnknownCustomCombiner(format!("{combine_digest:02x?}"))
                })?;
                let meet_fn = reg.meet.as_ref().ok_or_else(|| {
                    MaskAlgebraError::CustomCombinerFailed("missing meet function".into())
                })?;
                let ba = extract_bytes_or_default(fnum, Some(va), identity_bytes)?;
                let bb = extract_bytes_or_default(fnum, Some(vb), identity_bytes)?;
                let m = meet_fn(ba, bb)?;
                if m == *identity_bytes || m.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(FieldValue::Bytes(Bytes::from(m))))
                }
            }
            _ => Err(MaskAlgebraError::UnsupportedClassOp {
                op: "meet",
                required: AlgebraClass::Lattice,
                actual: rule.algebra_class(),
            }),
        }
    }
}

fn extract_i64(
    fnum: u32,
    combiner: &'static str,
    v: Option<&FieldValue>,
) -> Result<i64, MaskAlgebraError> {
    match v {
        None => Ok(0),
        Some(FieldValue::Scalar(Scalar::Int64(x))) => Ok(*x),
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner,
        }),
    }
}

fn extract_opt_u64(
    fnum: u32,
    combiner: &'static str,
    v: Option<&FieldValue>,
) -> Result<Option<u64>, MaskAlgebraError> {
    match v {
        None => Ok(None),
        Some(FieldValue::Scalar(Scalar::Uint64(x))) => Ok(Some(*x)),
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner,
        }),
    }
}

fn extract_i64_vec(fnum: u32, v: Option<&FieldValue>) -> Result<Vec<i64>, MaskAlgebraError> {
    match v {
        None => Ok(Vec::new()),
        Some(FieldValue::Repeated(list)) => {
            let mut out = Vec::with_capacity(list.len());
            for item in list.iter() {
                match item {
                    FieldValue::Scalar(Scalar::Int64(x)) => out.push(*x),
                    _ => {
                        return Err(MaskAlgebraError::FieldTypeMismatch {
                            field_number: fnum,
                            combiner: "ADD_I64_VEC",
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner: "ADD_I64_VEC",
        }),
    }
}

fn extract_zset_map(
    fnum: u32,
    v: Option<&FieldValue>,
) -> Result<BTreeMap<MapKey, i64>, MaskAlgebraError> {
    match v {
        None => Ok(BTreeMap::new()),
        Some(FieldValue::Map(map)) => {
            let mut out = BTreeMap::new();
            for (k, mv) in map.iter() {
                match mv {
                    FieldValue::Scalar(Scalar::Int64(w)) => {
                        if *w != 0 {
                            out.insert(k.clone(), *w);
                        }
                    }
                    _ => {
                        return Err(MaskAlgebraError::FieldTypeMismatch {
                            field_number: fnum,
                            combiner: "ZSET_BYTES",
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner: "ZSET_BYTES",
        }),
    }
}

fn extract_bytes<'a>(
    fnum: u32,
    combiner: &'static str,
    v: Option<&'a FieldValue>,
) -> Result<&'a [u8], MaskAlgebraError> {
    match v {
        None => Ok(&[]),
        Some(FieldValue::Bytes(b)) => Ok(b.as_ref()),
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner,
        }),
    }
}

fn extract_bytes_or_default<'a>(
    fnum: u32,
    v: Option<&'a FieldValue>,
    default_bytes: &'a [u8],
) -> Result<&'a [u8], MaskAlgebraError> {
    match v {
        None => Ok(default_bytes),
        Some(FieldValue::Bytes(b)) => Ok(b.as_ref()),
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner: "CUSTOM",
        }),
    }
}

fn extract_string_set(
    fnum: u32,
    v: Option<&FieldValue>,
) -> Result<BTreeSet<String>, MaskAlgebraError> {
    match v {
        None => Ok(BTreeSet::new()),
        Some(FieldValue::Repeated(list)) => {
            let mut out = BTreeSet::new();
            for item in list.iter() {
                match item {
                    FieldValue::String(s) => {
                        out.insert(s.to_string());
                    }
                    _ => {
                        return Err(MaskAlgebraError::FieldTypeMismatch {
                            field_number: fnum,
                            combiner: "SET_UNION",
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(MaskAlgebraError::FieldTypeMismatch {
            field_number: fnum,
            combiner: "SET_UNION",
        }),
    }
}

// ── Schema-Driven Positive Expansion (`expand_positive_region`) ─────────────

/// Result of expanding a [`RegionMask`] against a Protobuf [`MessageDescriptor`] so non-group
/// monoids and semilattices can attach annotations to exclusion-defined regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedRegion {
    /// Positive [`FieldPath`]s produced by expanding finite message-level exclusions.
    pub positive_paths: Vec<FieldPath>,
    /// Exclusion-guarded [`RegionMask`] sub-regions over open collections (repeated/map fields)
    /// whose infinite/open complement cannot be finitely enumerated.
    pub guarded: Vec<RegionMask>,
}

impl ExpandedRegion {
    /// Returns `true` when `path` is covered by either `positive_paths` or `guarded`.
    pub fn contains(&self, path: &FieldPath) -> bool {
        for p in &self.positive_paths {
            if RegionMask::from_path(p).contains(path) {
                return true;
            }
        }
        self.guarded.iter().any(|g| g.contains(path))
    }
}

/// Expand `region` against `desc` into finite positive field paths plus any guarded open-collection
/// exclusion regions.
///
/// For example, on a `Patient { id = 1; name = 2; ssn = 3; diagnoses = 4 (repeated); }`:
/// - `Patient \ {Patient.ssn}` expands to `positive_paths = [id, name, diagnoses]`, `guarded = []`.
/// - `Patient \ {Patient.diagnoses[0]}` expands to `positive_paths = [id, name, ssn]`,
///   `guarded = [diagnoses \ {diagnoses[0]}]`.
pub fn expand_positive_region(
    region: &RegionMask,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> ExpandedRegion {
    let mut positive_paths = Vec::new();
    let mut guarded = Vec::new();
    let mut prefix = Vec::new();
    expand_rec(
        region,
        pool,
        desc,
        &mut prefix,
        &mut positive_paths,
        &mut guarded,
    );
    ExpandedRegion {
        positive_paths,
        guarded,
    }
}

fn expand_rec(
    region: &RegionMask,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    prefix: &mut Vec<PathStep>,
    positive_paths: &mut Vec<FieldPath>,
    guarded: &mut Vec<RegionMask>,
) {
    if region.is_empty() {
        return;
    }
    if !region.has_exclusions()
        && let Some(paths) = region.positive_paths()
    {
        for p in paths {
            let mut combined = prefix.clone();
            combined.extend(p.steps().iter().cloned());
            positive_paths.push(FieldPath::new(combined));
        }
        return;
    }

    // Region has exclusions at or below this message: enumerate this message's finite schema fields!
    for field in desc.fields() {
        let fnum = field.number();
        let is_collection = matches!(
            field.kind(),
            DescFieldKind::List(_) | DescFieldKind::Map { .. }
        );

        if is_collection {
            let sub_whole = region.project_field_whole(fnum);
            let has_subs = region.field_has_subscripts(fnum);
            if !has_subs {
                if sub_whole.is_all() {
                    let mut p = prefix.clone();
                    p.push(PathStep::field(fnum));
                    positive_paths.push(FieldPath::new(p));
                } else if !sub_whole.is_empty() {
                    let wrapped = wrap_prefix(prefix, &sub_whole.wrap_under_field(fnum));
                    guarded.push(wrapped);
                }
            } else {
                // Intersect `region` with `FieldPath([fnum])` at this message level.
                let field_slice = region.intersect(&RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::field(fnum),
                ])));
                if !field_slice.is_empty() {
                    if !field_slice.has_exclusions()
                        && let Some(paths) = field_slice.positive_paths()
                    {
                        for p in paths {
                            let mut combined = prefix.clone();
                            combined.extend(p.steps().iter().cloned());
                            positive_paths.push(FieldPath::new(combined));
                        }
                    } else {
                        guarded.push(wrap_prefix(prefix, &field_slice));
                    }
                }
            }
            continue;
        }

        let sub = region.project_field_whole(fnum);
        if sub.is_empty() {
            continue;
        }
        if sub.is_all() {
            let mut p = prefix.clone();
            p.push(PathStep::field(fnum));
            positive_paths.push(FieldPath::new(p));
            continue;
        }
        prefix.push(PathStep::field(fnum));
        if let DescFieldKind::Singular(SingularKind::Message(msg_name)) = field.kind() {
            let child_desc = pool.message(msg_name);
            expand_rec(&sub, pool, child_desc, prefix, positive_paths, guarded);
        } else if !sub.has_exclusions()
            && let Some(paths) = sub.positive_paths()
        {
            for p in paths {
                let mut combined = prefix.clone();
                combined.extend(p.steps().iter().cloned());
                positive_paths.push(FieldPath::new(combined));
            }
        } else {
            guarded.push(wrap_prefix(prefix, &sub));
        }
        prefix.pop();
    }
}

fn wrap_prefix(prefix: &[PathStep], region: &RegionMask) -> RegionMask {
    let mut cur = region.clone();
    for step in prefix.iter().rev() {
        cur = match &step.subscript {
            None | Some(protoarc_rule::Subscript::Wildcard) => {
                cur.wrap_under_field(step.field_number)
            }
            Some(protoarc_rule::Subscript::Index(i)) => cur.wrap_under_index(step.field_number, *i),
            Some(protoarc_rule::Subscript::Key(k)) => {
                cur.wrap_under_key(step.field_number, k.clone())
            }
            Some(protoarc_rule::Subscript::Range(_)) => cur.wrap_under_field(step.field_number),
        };
    }
    cur
}

/// Convert a [`ProtoNode`] (helper exposed for wire tests and adapters).
pub fn proto_arc_from_fields(fields: BTreeMap<u32, FieldValue>) -> ProtoArc {
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        fields,
        Vec::new(),
    )))
}
