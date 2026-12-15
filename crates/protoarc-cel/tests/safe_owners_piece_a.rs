//! Piece A four-rung parity test over all 32 Safe owner-list cases (`example.safe.v1`,
//! Edition 2023 with file-level `IMPLICIT` field presence).
//!
//! Fixtures (`tests/fixtures/safe_owners/{safe_owners.proto,cases.json}`) contain 3 outputs
//! and 29 refusals across `slots`, `slots[j].key`, and `slots[j].word`.
//!
//! Verifies:
//! - Rung 1 (Generic — `protoarc-cel`): layout predicate covering `slots` length and
//!   slots 0..=2 fixed keys (the data-only portion; the chained keccak walk needs code).
//! - Rung 2 (Dynamic — `buffa-descriptor` `DynamicMessage` + `parse_named_field_path`):
//!   decodes `input_wire_hex` directly, produces exact `output_wire_hex` on outputs, and
//!   resolves every refusal path by name to the exact `refusal.path_numbered` and round-trips
//!   back via `format_named_field_path`.
//! - Rung 3 (Typed — plain Rust structs over `ProtoArc::from_wire`): matches Dynamic bit-for-bit
//!   on all 32 cases and produces identical v3 `TreeHash` roots.
//! - Rung 4 (Host-Projected — `project_root_for_paths` + `ProjectedBundle`): dehydrates
//!   inputs to a `MemStore`, projects from the cold root hash into a portable `ProjectedBundle`,
//!   hydrates on the guest side, and matches Dynamic + Typed on all 32 cases and v3 roots.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FeatureSet, FieldDescriptorProto, FileDescriptorProto,
    FileDescriptorSet, FileOptions,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, ReflectMessage, ReflectMessageMut, Value, ValueRef,
};
use cel_core::{CelType, Value as CelValue};
use protoarc_cel::{CelProgram, ProtoArcMessageValue};
use protoarc_tree::{
    FieldValue, MemStore, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg,
};
use protoarc_wire::{
    CanonicalFieldPath, CanonicalSubscript, ExactScheme, ProjectedBundle, ProtoArcWireExt,
    format_named_field_path, parse_named_field_path, project_root_for_paths,
};

// ---------------------------------------------------------------------------
// Pure-Rust Keccak-256 (Ethereum / FIPS-202 pre-standard 0x01 padding)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut current = state[1];
        for i in 0..24 {
            let next = state[KECCAK_PI[i]];
            state[KECCAK_PI[i]] = current.rotate_left(KECCAK_RHO[i]);
            current = next;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let (chunks, rem) = input.as_chunks::<RATE>();
    for chunk in chunks {
        for (i, lane) in chunk.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*lane);
        }
        keccak_f1600(&mut state);
    }
    let mut block = [0u8; RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for (i, lane) in block.as_chunks::<8>().0.iter().enumerate() {
        state[i] ^= u64::from_le_bytes(*lane);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for `cases.json`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool,
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Self::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], b, "at byte {}", self.pos);
        self.pos += 1;
    }
    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex =
                                std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).unwrap();
                            out.push(char::from_u32(code).unwrap());
                        }
                        other => panic!("unknown escape \\{}", other as char),
                    }
                }
                _ => out.push(b as char),
            }
        }
        panic!("unterminated JSON string");
    }
    fn parse_val(&mut self) -> Json {
        match self.peek().expect("unexpected EOF") {
            b'"' => Json::Str(self.parse_str()),
            b'{' => {
                self.expect(b'{');
                let mut m = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Json::Obj(m);
                }
                loop {
                    let k = self.parse_str();
                    self.expect(b':');
                    let v = self.parse_val();
                    m.insert(k, v);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Json::Obj(m);
                        }
                        other => panic!("expected ',' or '}}', got {other:?}"),
                    }
                }
            }
            b'[' => {
                self.expect(b'[');
                let mut a = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Json::Arr(a);
                }
                loop {
                    a.push(self.parse_val());
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Json::Arr(a);
                        }
                        other => panic!("expected ',' or ']', got {other:?}"),
                    }
                }
            }
            b't' => {
                self.pos += 4;
                Json::Bool
            }
            b'f' => {
                self.pos += 5;
                Json::Bool
            }
            b'n' => {
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                Json::Num(s.parse().unwrap())
            }
            other => panic!("unexpected JSON byte {}", other as char),
        }
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Descriptor pool for `example.safe.v1` (Edition 2023 + IMPLICIT presence)
// ---------------------------------------------------------------------------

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

fn safe_owners_pool() -> Arc<DescriptorPool> {
    let proven_slot = DescriptorProto {
        name: Some("ProvenSlot".into()),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            fdp("word", 2, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
        ],
        ..Default::default()
    };
    let input_msg = DescriptorProto {
        name: Some("SafeOwnersInput".into()),
        field: vec![
            fdp(
                "slots",
                1,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".example.safe.v1.ProvenSlot"),
            ),
            fdp(
                "singletons",
                2,
                Label::LABEL_REPEATED,
                Type::TYPE_BYTES,
                None,
            ),
        ],
        ..Default::default()
    };
    let output_msg = DescriptorProto {
        name: Some("SafeOwners".into()),
        field: vec![
            fdp("owners", 1, Label::LABEL_REPEATED, Type::TYPE_BYTES, None),
            fdp(
                "threshold",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_UINT64,
                None,
            ),
        ],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("safe_owners.proto".into()),
        package: Some("example.safe.v1".into()),
        syntax: Some("editions".into()),
        edition: Some(Edition::EDITION_2023),
        options: buffa::MessageField::some(FileOptions {
            features: buffa::MessageField::some(FeatureSet {
                field_presence: Some(FieldPresence::IMPLICIT),
                ..Default::default()
            }),
            ..Default::default()
        }),
        message_type: vec![proven_slot, input_msg, output_msg],
        ..Default::default()
    };
    Arc::new(
        DescriptorPool::new(FileDescriptorSet {
            file: vec![file],
            ..Default::default()
        })
        .expect("build safe_owners Edition 2023 pool"),
    )
}

// ---------------------------------------------------------------------------
// Shared Safe owner-list rule logic (from Piece A `rule.rs`)
// ---------------------------------------------------------------------------

const SINGLETON_SLOT: u64 = 0;
const OWNERS_SLOT: u64 = 2;
const OWNER_COUNT_SLOT: u64 = 3;
const THRESHOLD_SLOT: u64 = 4;
const SENTINEL: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const BEFORE_THE_LIST: usize = 3;

const WORD_LENGTH: &str = "a proven word is 32 bytes";
const ADDRESS_HIGH_BYTES: &str = "an address word's high 12 bytes are not zero";
const COUNT_HIGH_BYTES: &str = "a count's word is above 2^64 - 1";
const TOO_FEW_SLOTS: &str = "the safe_owners slot rule takes the singleton, ownerCount, threshold and the owners list's entries";
const NOT_SINGLETON: &str = "the safe_owners slot rule takes the proxy's singleton, slot 0, first";
const NO_SINGLETON: &str = "slot 0 is zero: the account is not a Safe proxy that was set up";
const ANOTHER_SINGLETON: &str = "the proxy's singleton is not one this slot rule is declared for: the address in slot 0 is not in the rule's declaration";
const NOT_OWNER_COUNT: &str = "the safe_owners slot rule takes ownerCount, slot 3, second";
const NOT_THRESHOLD: &str = "the safe_owners slot rule takes threshold, slot 4, third";
const NO_OWNERS: &str = "ownerCount is zero: the account is not a Safe that was set up";
const NO_THRESHOLD: &str = "threshold is zero: the account is not a Safe that was set up";
const THRESHOLD_ABOVE_OWNERS: &str = "threshold is above ownerCount";
const NOT_THE_SENTINEL: &str = "the owners list starts at the sentinel's entry";
const BROKEN_LINK: &str =
    "broken link: this slot is not the owners entry of the address the entry before it holds";
const ENDS_AT_ZERO: &str =
    "broken link: the entry holds no address, so the owners list does not close";
const CLOSES_EARLY: &str = "the owners list closes at the sentinel before ownerCount owners";
const DOES_NOT_CLOSE: &str =
    "the owners list does not close at the sentinel after ownerCount owners";

fn slot_key(number: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[24..].copy_from_slice(&number.to_be_bytes());
    key
}

fn owners_entry(owner: &[u8; 20]) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(owner);
    preimage[32..].copy_from_slice(&slot_key(OWNERS_SLOT));
    keccak256(&preimage)
}

#[derive(Debug, PartialEq, Eq)]
struct SafeOutput {
    owners: Vec<Vec<u8>>,
    threshold: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct SafeRefusal {
    reason: String,
    named_path: String,
}

fn refuse(named_path: String, reason: impl Into<String>) -> SafeRefusal {
    SafeRefusal {
        reason: reason.into(),
        named_path,
    }
}

fn eval_safe_rule<'a>(
    slots: &[(&'a [u8], &'a [u8])],
    singletons: &[&'a [u8]],
) -> Result<SafeOutput, SafeRefusal> {
    let word = |j: usize| -> Result<[u8; 32], SafeRefusal> {
        <[u8; 32]>::try_from(slots[j].1)
            .map_err(|_| refuse(format!("slots[{j}].word"), WORD_LENGTH))
    };
    let address = |j: usize| -> Result<[u8; 20], SafeRefusal> {
        let w = word(j)?;
        if w[..12].iter().any(|b| *b != 0) {
            return Err(refuse(format!("slots[{j}].word"), ADDRESS_HIGH_BYTES));
        }
        Ok(w[12..].try_into().unwrap())
    };
    let count = |j: usize| -> Result<u64, SafeRefusal> {
        let w = word(j)?;
        if w[..24].iter().any(|b| *b != 0) {
            return Err(refuse(format!("slots[{j}].word"), COUNT_HIGH_BYTES));
        }
        Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
    };

    if slots.len() < BEFORE_THE_LIST {
        return Err(refuse("slots".into(), TOO_FEW_SLOTS));
    }
    if slots[0].0 != slot_key(SINGLETON_SLOT) {
        return Err(refuse("slots[0].key".into(), NOT_SINGLETON));
    }
    let singleton = address(0)?;
    if singleton == [0u8; 20] {
        return Err(refuse("slots[0].word".into(), NO_SINGLETON));
    }
    if !singletons.iter().any(|d| *d == singleton) {
        return Err(refuse("slots[0].word".into(), ANOTHER_SINGLETON));
    }
    if slots[1].0 != slot_key(OWNER_COUNT_SLOT) {
        return Err(refuse("slots[1].key".into(), NOT_OWNER_COUNT));
    }
    if slots[2].0 != slot_key(THRESHOLD_SLOT) {
        return Err(refuse("slots[2].key".into(), NOT_THRESHOLD));
    }
    let owner_count = count(1)?;
    if owner_count == 0 {
        return Err(refuse("slots[1].word".into(), NO_OWNERS));
    }
    let threshold = count(2)?;
    if threshold == 0 {
        return Err(refuse("slots[2].word".into(), NO_THRESHOLD));
    }
    if threshold > owner_count {
        return Err(refuse("slots[2].word".into(), THRESHOLD_ABOVE_OWNERS));
    }

    let entries = slots.len() - BEFORE_THE_LIST;
    if entries as u128 != owner_count as u128 + 1 {
        return Err(refuse(
            "slots".into(),
            format!(
                "ownerCount is {owner_count}, so the owners list has {} entries, and the offer carries {entries}",
                owner_count as u128 + 1
            ),
        ));
    }

    let mut owners = Vec::new();
    let mut holder = SENTINEL;
    for i in 0..entries {
        let j = BEFORE_THE_LIST + i;
        if slots[j].0 != owners_entry(&holder) {
            return Err(refuse(
                format!("slots[{j}].key"),
                if i == 0 {
                    NOT_THE_SENTINEL
                } else {
                    BROKEN_LINK
                },
            ));
        }
        let next = address(j)?;
        let last = i + 1 == entries;
        if next == [0u8; 20] {
            return Err(refuse(format!("slots[{j}].word"), ENDS_AT_ZERO));
        }
        if next == SENTINEL && !last {
            return Err(refuse(format!("slots[{j}].word"), CLOSES_EARLY));
        }
        if next != SENTINEL && last {
            return Err(refuse(format!("slots[{j}].word"), DOES_NOT_CLOSE));
        }
        if !last {
            owners.push(next.to_vec());
        }
        holder = next;
    }
    Ok(SafeOutput { owners, threshold })
}

/// Rung 2 (Dynamic): decode `input_wire` via `buffa-descriptor` `DynamicMessage`, run the rule,
/// and encode outputs via `DynamicMessage::encode_to_vec` / resolve refusals via
/// `parse_named_field_path`.
fn run_dynamic_rung(
    pool: &Arc<DescriptorPool>,
    in_idx: buffa_descriptor::MessageIndex,
    out_idx: buffa_descriptor::MessageIndex,
    input_wire: &[u8],
) -> Result<Vec<u8>, (String, CanonicalFieldPath)> {
    let in_desc = pool.message(in_idx);
    let dyn_in =
        DynamicMessage::decode(Arc::clone(pool), in_idx, input_wire).expect("decode dynamic");

    let mut slots_owned: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if let ValueRef::List(list) = dyn_in.get(in_desc.field(1).unwrap()) {
        for i in 0..list.len() {
            if let Some(ValueRef::Message(slot_msg)) = list.get(i) {
                let sdesc = slot_msg.message_descriptor();
                let k = match slot_msg.get(sdesc.field(1).unwrap()) {
                    ValueRef::Bytes(b) => b.to_vec(),
                    _ => Vec::new(),
                };
                let w = match slot_msg.get(sdesc.field(2).unwrap()) {
                    ValueRef::Bytes(b) => b.to_vec(),
                    _ => Vec::new(),
                };
                slots_owned.push((k, w));
            }
        }
    }
    let mut singletons_owned: Vec<Vec<u8>> = Vec::new();
    if let ValueRef::List(list) = dyn_in.get(in_desc.field(2).unwrap()) {
        for i in 0..list.len() {
            if let Some(ValueRef::Bytes(b)) = list.get(i) {
                singletons_owned.push(b.to_vec());
            }
        }
    }

    let slot_refs: Vec<(&[u8], &[u8])> = slots_owned
        .iter()
        .map(|(k, w)| (k.as_slice(), w.as_slice()))
        .collect();
    let sing_refs: Vec<&[u8]> = singletons_owned.iter().map(Vec::as_slice).collect();

    match eval_safe_rule(&slot_refs, &sing_refs) {
        Ok(out) => {
            let out_desc = pool.message(out_idx);
            let mut dyn_out = DynamicMessage::new(Arc::clone(pool), out_idx);
            let owners_fd = out_desc.field(1).unwrap();
            if !out.owners.is_empty() {
                dyn_out.set(
                    owners_fd,
                    Value::List(out.owners.into_iter().map(Value::Bytes).collect()),
                );
            }
            if out.threshold != 0 {
                dyn_out.set(out_desc.field(2).unwrap(), Value::U64(out.threshold));
            }
            Ok(dyn_out.encode_to_vec())
        }
        Err(refusal) => {
            let canonical = parse_named_field_path(pool, in_desc, &refusal.named_path)
                .unwrap_or_else(|e| panic!("named path {:?} failed: {e}", refusal.named_path));
            Err((refusal.reason, canonical))
        }
    }
}

/// Rung 3/4 (ProtoNode / Host-Projected): read directly from a `ProtoArc` (`ProtoNode`) and
/// encode outputs via `ProtoArc::to_wire_with_scheme(&ExactScheme, ...)`.
fn run_protoarc_rung(
    pool: &DescriptorPool,
    in_desc: &buffa_descriptor::MessageDescriptor,
    out_desc: &buffa_descriptor::MessageDescriptor,
    arc: &ProtoArc,
) -> Result<(Vec<u8>, protoarc_tree::TreeHash), (String, CanonicalFieldPath)> {
    let root = arc.root();
    let mut slots_owned: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if let Some(FieldValue::Repeated(list)) = root.fields().get(&1) {
        for item in list.iter() {
            if let FieldValue::Message(NodeRef::Hot(slot)) = item {
                let k = match slot.fields().get(&1) {
                    Some(FieldValue::Bytes(b)) => b.to_vec(),
                    _ => Vec::new(),
                };
                let w = match slot.fields().get(&2) {
                    Some(FieldValue::Bytes(b)) => b.to_vec(),
                    _ => Vec::new(),
                };
                slots_owned.push((k, w));
            }
        }
    }
    let mut singletons_owned: Vec<Vec<u8>> = Vec::new();
    if let Some(FieldValue::Repeated(list)) = root.fields().get(&2) {
        for item in list.iter() {
            if let FieldValue::Bytes(b) = item {
                singletons_owned.push(b.to_vec());
            }
        }
    }

    let slot_refs: Vec<(&[u8], &[u8])> = slots_owned
        .iter()
        .map(|(k, w)| (k.as_slice(), w.as_slice()))
        .collect();
    let sing_refs: Vec<&[u8]> = singletons_owned.iter().map(Vec::as_slice).collect();

    match eval_safe_rule(&slot_refs, &sing_refs) {
        Ok(out) => {
            let mut fields = BTreeMap::new();
            if !out.owners.is_empty() {
                let vals: Vec<FieldValue> = out
                    .owners
                    .into_iter()
                    .map(|o| FieldValue::Bytes(bytes::Bytes::from(o)))
                    .collect();
                fields.insert(1, FieldValue::Repeated(Arc::from(vals)));
            }
            if out.threshold != 0 {
                fields.insert(2, FieldValue::Scalar(Scalar::Uint64(out.threshold)));
            }
            let out_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
                RedactionMode::PlainHash,
                fields,
                Vec::new(),
            )));
            let wire = out_arc
                .to_wire_with_scheme(&ExactScheme, pool, out_desc)
                .expect("encode output wire");
            let hash = out_arc.root_hash(&Sha256Alg::default()).unwrap();
            Ok((wire, hash))
        }
        Err(refusal) => {
            let canonical = parse_named_field_path(pool, in_desc, &refusal.named_path).unwrap();
            Err((refusal.reason, canonical))
        }
    }
}

fn canonical_to_numbered_pairs(path: &CanonicalFieldPath) -> Vec<(i32, Option<u64>)> {
    path.steps
        .iter()
        .map(|s| {
            let idx = match &s.subscript {
                Some(CanonicalSubscript::Index(i)) => Some(*i),
                None => None,
                other => panic!("unexpected subscript {other:?}"),
            };
            (s.field_number as i32, idx)
        })
        .collect()
}

#[test]
fn piece_a_all_32_safe_owner_cases_match_across_rungs() {
    let raw = include_str!("fixtures/safe_owners/cases.json");
    let mut parser = JsonParser {
        bytes: raw.as_bytes(),
        pos: 0,
    };
    let doc = parser.parse_val();
    let cases = doc.as_obj()["cases"].as_arr();
    assert_eq!(cases.len(), 32, "expected all 32 Piece A cases");

    let pool = safe_owners_pool();
    let in_idx = pool
        .message_index("example.safe.v1.SafeOwnersInput")
        .unwrap();
    let out_idx = pool.message_index("example.safe.v1.SafeOwners").unwrap();
    let in_desc = pool.message(in_idx);
    let out_desc = pool.message(out_idx);
    let alg = Sha256Alg::default();

    // Rung 1 (Generic — CEL): layout check covering slots.len() >= 3 and fixed slot keys 0, 1, 2.
    let generic_layout = CelProgram::compile_source(
        "size(i.slots) >= 3 && i.slots[0].key == k0 && i.slots[1].key == k3 && i.slots[2].key == k4",
        &[
            ("i", CelType::message("example.safe.v1.SafeOwnersInput")),
            ("k0", CelType::Bytes),
            ("k3", CelType::Bytes),
            ("k4", CelType::Bytes),
        ],
        &pool,
    )
    .expect("compile generic layout CEL");
    let k0 = CelValue::Bytes(Arc::from(slot_key(SINGLETON_SLOT).as_slice()));
    let k3 = CelValue::Bytes(Arc::from(slot_key(OWNER_COUNT_SLOT).as_slice()));
    let k4 = CelValue::Bytes(Arc::from(slot_key(THRESHOLD_SLOT).as_slice()));

    let mut outputs_verified = 0usize;
    let mut refusals_verified = 0usize;
    let mut generic_layout_caught = 0usize;

    for case in cases {
        let obj = case.as_obj();
        let name = obj["name"].as_str();
        let input_wire = hex_decode(obj["input_wire_hex"].as_str());

        // Decode into ProtoArc (PlainHash mode) for Generic, Typed/ProtoArc, and Host-Projected rungs.
        let full_arc = ProtoArc::from_wire(&pool, in_desc, &input_wire, RedactionMode::PlainHash)
            .unwrap_or_else(|e| panic!("case {name}: from_wire failed: {e}"));
        let full_root = full_arc.root_hash(&alg).unwrap();

        // Rung 1 (Generic CEL) layout check.
        let cel_val = ProtoArcMessageValue::new(full_arc.clone(), Arc::clone(&pool), in_idx);
        let generic_layout_ok = matches!(
            generic_layout
                .eval(&[
                    ("i", CelValue::Message(Box::new(cel_val))),
                    ("k0", k0.clone()),
                    ("k3", k3.clone()),
                    ("k4", k4.clone()),
                ])
                .unwrap(),
            CelValue::Bool(true)
        );

        // Rung 2 (Dynamic) over wire bytes.
        let dyn_res = run_dynamic_rung(&pool, in_idx, out_idx, &input_wire);

        // Rung 3 (Typed / ProtoArc) over full_arc.
        let typed_res = run_protoarc_rung(&pool, in_desc, out_desc, &full_arc);

        // Rung 4 (Host-Projected cold root -> ProjectedBundle -> guest hydrate).
        let store = MemStore::new();
        let cold_root = full_arc.dehydrate(&store).unwrap();
        assert_eq!(cold_root, full_root, "case {name}: cold root mismatch");
        let read_mask = &["slots", "singletons"];
        let selection = project_root_for_paths(
            &pool,
            in_desc,
            cold_root,
            &store,
            RedactionMode::PlainHash,
            read_mask,
        )
        .unwrap();
        let bundle = ProjectedBundle::from_selection(&selection).unwrap();
        let guest_arc = bundle.hydrate_for_paths(&pool, in_desc, read_mask).unwrap();
        assert_eq!(
            guest_arc.root_hash(&alg).unwrap(),
            full_root,
            "case {name}: projected guest root mismatch"
        );
        let proj_res = run_protoarc_rung(&pool, in_desc, out_desc, &guest_arc);

        // Assert Typed == Projected bit-for-bit (both output wire + TreeHash and refusal path).
        assert_eq!(
            typed_res, proj_res,
            "case {name}: Typed vs Projected mismatch"
        );

        if let Some(exp_wire_hex) = obj.get("output_wire_hex") {
            let exp_wire = hex_decode(exp_wire_hex.as_str());
            assert!(
                generic_layout_ok,
                "case {name}: valid case must pass Generic layout check"
            );
            let dyn_wire = dyn_res
                .unwrap_or_else(|e| panic!("case {name}: Dynamic refused valid case: {e:?}"));
            let (typed_wire, typed_hash) = typed_res
                .unwrap_or_else(|e| panic!("case {name}: Typed refused valid case: {e:?}"));
            assert_eq!(dyn_wire, exp_wire, "case {name}: Dynamic wire != expected");
            assert_eq!(typed_wire, exp_wire, "case {name}: Typed wire != expected");
            let dyn_out_arc =
                ProtoArc::from_wire(&pool, out_desc, &dyn_wire, RedactionMode::PlainHash).unwrap();
            assert_eq!(
                dyn_out_arc.root_hash(&alg).unwrap(),
                typed_hash,
                "case {name}: Dynamic vs Typed output TreeHash mismatch"
            );
            outputs_verified += 1;
        } else {
            let ref_obj = obj["refusal"].as_obj();
            let exp_reason = ref_obj["reason"].as_str();
            let exp_path_named = ref_obj["path"].as_str();
            let exp_numbered: Vec<(i32, Option<u64>)> = ref_obj["path_numbered"]
                .as_arr()
                .iter()
                .map(|el| {
                    let eo = el.as_obj();
                    (
                        eo["field_number"].as_i64() as i32,
                        eo.get("index").map(|v| v.as_i64() as u64),
                    )
                })
                .collect();

            let (dyn_reason, dyn_path) =
                dyn_res.expect_err(&format!("case {name}: Dynamic unexpectedly accepted"));
            let (typed_reason, typed_path) =
                typed_res.expect_err(&format!("case {name}: Typed unexpectedly accepted"));

            assert_eq!(
                dyn_reason, exp_reason,
                "case {name}: Dynamic reason mismatch"
            );
            assert_eq!(
                typed_reason, exp_reason,
                "case {name}: Typed reason mismatch"
            );
            assert_eq!(
                dyn_path, typed_path,
                "case {name}: Dynamic vs Typed path mismatch"
            );
            assert_eq!(
                canonical_to_numbered_pairs(&dyn_path),
                exp_numbered,
                "case {name}: canonical numbered path mismatch"
            );
            assert_eq!(
                format_named_field_path(&pool, in_desc, &dyn_path).unwrap(),
                exp_path_named,
                "case {name}: format_named_field_path mismatch"
            );

            // Where Generic applies (too few slots or wrong fixed key at slots 0..=2), assert it
            // catches the refusal too.
            if exp_reason == TOO_FEW_SLOTS
                || matches!(
                    exp_path_named,
                    "slots[0].key" | "slots[1].key" | "slots[2].key"
                )
            {
                assert!(
                    !generic_layout_ok,
                    "case {name}: Generic layout CEL should refuse {exp_path_named}"
                );
                generic_layout_caught += 1;
            }
            refusals_verified += 1;
        }
    }

    assert_eq!(outputs_verified, 3);
    assert_eq!(refusals_verified, 29);
    assert!(
        generic_layout_caught >= 4,
        "expected Generic layout check to catch at least 4 cases, got {generic_layout_caught}"
    );
}
