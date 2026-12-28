// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Selective projection: `select`, `drop` and `apply`.
//!
//! The first part is the one-to-one port of `tests/disclose.rs` (E4.0.1): the nine E4.A1
//! cases under a mode `NONE` `select` (case 4 with default placeholders), the
//! refusals and the `Cold`-value rules. The second part covers twelve projection cases on the
//! `big_order` fixture under both `NONE` and `PLAIN_HASH`. Materializing to protobuf bytes
//! (cases 4 and 7) is in `protoarc-wire`'s `tests/mask.rs`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use protoarc_tree::{
    ArcError, Blake3Alg, BlockStore, COLLECTION_CHUNK_SIZE, DecodeOptions, FieldKind,
    FieldKindTable, FieldPath, FieldValue, HasherAlg, IndexRange, MapKey, Mask, MemStore,
    MessageId, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar, ScalarKind,
    Selection, Sha256Alg, StoreError, StubKind, TreeHash, UnknownField, ValueKind, WireType,
    encode_node_block,
};

// Order
const ID: u32 = 1; // string
const LINES: u32 = 2; // repeated Line
const SHIPPING: u32 = 3; // Ship
const TAGS: u32 = 4; // map<string, string>
const NOTES: u32 = 5; // map<string, Line>
const AMOUNT: u32 = 6; // uint64
const BLOB: u32 = 7; // bytes
const CODES: u32 = 8; // repeated int32
const CARD: u32 = 9; // oneof pay
const IBAN: u32 = 10; // oneof pay
// Line
const SKU: u32 = 1; // string
const QTY: u32 = 2; // uint32
const NOTE: u32 = 3; // string
// Ship
const ADDRESS: u32 = 1; // string
const ZIP: u32 = 2; // int64
// Order fixture
const HISTORY: u32 = 11; // repeated int64
const USERS: u32 = 12; // repeated User
const M: u32 = 13; // map<string, Entry>
// User
const NAME: u32 = 1; // string
const SSN: u32 = 2; // string
// Entry
const ENTRY_V: u32 = 1; // string
const ENTRY_W: u32 = 2; // string

const SECRET_FIELD: &[u8; 16] = b"S3CRET-FIELD-#01";
const SECRET_UNKNOWN: &[u8; 16] = b"S3CRET-UNKNWN-02";
const SECRET_ELEMENT: &[u8; 16] = b"S3CRET-ELEMNT-03";
const SECRET_NESTED_UNKNOWN: &[u8; 16] = b"S3CRET-NESTED-04";
const ROOT_UNKNOWN: &[u8] = b"root-unknown";
const SHIP_UNKNOWN: &[u8] = b"ship-unknown";

struct Kinds {
    table: FieldKindTable,
    ship: MessageId,
}

fn kinds() -> Kinds {
    let mut table = FieldKindTable::new();
    let order = table.root();
    let line = table.message();
    let ship = table.message();
    use FieldKind::*;
    use ValueKind as V;
    table
        .field(order, ID, Singular(V::String))
        .unwrap()
        .field(order, LINES, List(V::Message(line)))
        .unwrap()
        .field(order, SHIPPING, Singular(V::Message(ship)))
        .unwrap()
        .field(order, TAGS, Map(V::String))
        .unwrap()
        .field(order, NOTES, Map(V::Message(line)))
        .unwrap()
        .field(order, AMOUNT, Singular(V::Scalar(ScalarKind::Uint64)))
        .unwrap()
        .field(order, BLOB, Singular(V::Bytes))
        .unwrap()
        .field(order, CODES, List(V::Scalar(ScalarKind::Int32)))
        .unwrap()
        .field(
            order,
            CARD,
            Oneof {
                group: 1,
                value: V::String,
            },
        )
        .unwrap()
        .field(
            order,
            IBAN,
            Oneof {
                group: 1,
                value: V::String,
            },
        )
        .unwrap()
        .field(line, SKU, Singular(V::String))
        .unwrap()
        .field(line, QTY, Singular(V::Scalar(ScalarKind::Uint32)))
        .unwrap()
        .field(line, NOTE, Singular(V::String))
        .unwrap()
        .field(ship, ADDRESS, Singular(V::String))
        .unwrap()
        .field(ship, ZIP, Singular(V::Scalar(ScalarKind::Int64)))
        .unwrap();
    let user = table.message();
    let entry = table.message();
    table
        .field(order, HISTORY, List(V::Scalar(ScalarKind::Int64)))
        .unwrap()
        .field(order, USERS, List(V::Message(user)))
        .unwrap()
        .field(order, M, Map(V::Message(entry)))
        .unwrap()
        .field(user, NAME, Singular(V::String))
        .unwrap()
        .field(user, SSN, Singular(V::String))
        .unwrap()
        .field(entry, ENTRY_V, Singular(V::String))
        .unwrap()
        .field(entry, ENTRY_W, Singular(V::String))
        .unwrap();
    Kinds { table, ship }
}

fn node(fields: Vec<(u32, FieldValue)>, unknown: Vec<UnknownField>) -> ProtoNode {
    ProtoNode::new(RedactionMode::None, fields.into_iter().collect(), unknown)
}

fn msg(n: ProtoNode) -> FieldValue {
    FieldValue::Message(NodeRef::hot(n))
}

fn unknown(field_number: u32, raw: &[u8]) -> UnknownField {
    let mut bytes = vec![raw.len() as u8];
    bytes.extend_from_slice(raw);
    UnknownField::new(field_number, WireType::LengthDelimited, bytes)
}

fn line(sku: &str, qty: u32, note: Option<&[u8]>) -> ProtoNode {
    let mut f = vec![
        (SKU, FieldValue::string(sku)),
        (QTY, FieldValue::Scalar(Scalar::Uint32(qty))),
    ];
    if let Some(n) = note {
        f.push((NOTE, FieldValue::string(std::str::from_utf8(n).unwrap())));
    }
    node(f, vec![])
}

/// A line carrying `SECRET_NESTED_UNKNOWN` in an unknown field.
fn line_with_unknown(sku: &str, qty: u32, note: Option<&[u8]>) -> ProtoNode {
    let base = line(sku, qty, note);
    node(
        base.fields().clone().into_iter().collect(),
        vec![unknown(14, SECRET_NESTED_UNKNOWN)],
    )
}

fn ship() -> ProtoNode {
    node(
        vec![
            (ADDRESS, FieldValue::string("1 Quay Street")),
            (ZIP, FieldValue::Scalar(Scalar::Int64(94110))),
        ],
        vec![unknown(15, SHIP_UNKNOWN)],
    )
}

/// `Order { id, lines: [L0, L1, L2], shipping, tags, notes, amount, blob, codes, card }`
/// with an unknown field at the root and inside `shipping`. `L0.note`, `blob` and the root
/// unknown field carry the planted secrets; `L2` has no `note`. `L2` and `notes["a"]` carry
/// `SECRET_NESTED_UNKNOWN` in an unknown field.
fn order() -> ProtoArc {
    let mut tags = BTreeMap::new();
    tags.insert(MapKey::from("k"), FieldValue::string("tag-k"));
    tags.insert(MapKey::from("other"), FieldValue::string("tag-other"));
    let mut notes = BTreeMap::new();
    notes.insert(
        MapKey::from("a"),
        msg(line_with_unknown("NOTE-A-SKU", 1, Some(b"note-a"))),
    );
    notes.insert(
        MapKey::from("b"),
        msg(line("NOTE-B-SKU", 2, Some(b"note-b"))),
    );
    let root = node(
        vec![
            (ID, FieldValue::string("ORD-1")),
            (
                LINES,
                FieldValue::repeated(vec![
                    msg(line("SKU-L0", 10, Some(SECRET_ELEMENT))),
                    msg(line("SKU-L1", 11, Some(b"note-l1"))),
                    msg(line_with_unknown("SKU-L2", 12, None)),
                ]),
            ),
            (SHIPPING, msg(ship())),
            (TAGS, FieldValue::map(tags)),
            (NOTES, FieldValue::map(notes)),
            (AMOUNT, FieldValue::Scalar(Scalar::Uint64(4200))),
            (BLOB, FieldValue::bytes(SECRET_FIELD)),
            (
                CODES,
                FieldValue::repeated(vec![
                    FieldValue::Scalar(Scalar::Int32(7)),
                    FieldValue::Scalar(Scalar::Int32(8)),
                ]),
            ),
            (CARD, FieldValue::string("4111")),
        ],
        vec![unknown(99, SECRET_UNKNOWN), unknown(98, ROOT_UNKNOWN)],
    );
    ProtoArc::from_node(Arc::new(root))
}

fn mask(paths: Vec<Vec<PathStep>>) -> Vec<FieldPath> {
    paths.into_iter().map(FieldPath::new).collect()
}

/// The arc of a selection that reached something set.
trait Shown {
    fn shown(self) -> ProtoArc;
}

impl Shown for Selection {
    fn shown(self) -> ProtoArc {
        assert!(!self.nothing_set(), "nothing selected is set: {self:?}");
        self.into_arc()
    }
}

fn f(n: u32) -> PathStep {
    PathStep::field(n)
}

/// Every byte reachable from `arc`: each node's block encoding (which carries child and
/// `Cold` hashes), each bytes, string and unknown field's raw content, and each `Cold` hash.
fn output_bytes(arc: &ProtoArc) -> Vec<u8> {
    fn walk_node(n: &ProtoNode, out: &mut Vec<u8>) {
        out.extend_from_slice(&encode_node_block(n));
        for u in n.unknown() {
            out.extend_from_slice(&u.raw_bytes);
        }
        for v in n.fields().values() {
            walk_value(v, out);
        }
    }
    fn walk_value(v: &FieldValue, out: &mut Vec<u8>) {
        match v {
            FieldValue::Bytes(b) => out.extend_from_slice(b),
            FieldValue::String(s) => out.extend_from_slice(s.as_bytes()),
            FieldValue::Message(NodeRef::Hot(n)) => walk_node(n, out),
            FieldValue::Message(NodeRef::Cold(c))
            | FieldValue::ColdBytes(c)
            | FieldValue::ColdString(c) => {
                for h in c.hashes().values() {
                    out.extend_from_slice(h.as_bytes());
                }
            }
            FieldValue::Repeated(items) => items.iter().for_each(|i| walk_value(i, out)),
            FieldValue::Map(m) => m.values().for_each(|i| walk_value(i, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk_node(arc.root(), &mut out);
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_cold(arc: &ProtoArc) {
    fn value(v: &FieldValue) {
        match v {
            FieldValue::Message(NodeRef::Hot(n)) => node(n),
            FieldValue::Message(NodeRef::Cold(_))
            | FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_) => panic!("Cold value in disclosed output: {v:?}"),
            FieldValue::Repeated(items) => items.iter().for_each(value),
            FieldValue::Map(m) => m.values().for_each(value),
            _ => {}
        }
    }
    fn node(n: &ProtoNode) {
        n.fields().values().for_each(value);
    }
    node(arc.root());
}

fn field_numbers(n: &ProtoNode) -> Vec<u32> {
    n.fields().keys().copied().collect()
}

fn child(n: &ProtoNode, field: u32) -> &ProtoNode {
    match n.get_field(field) {
        Some(FieldValue::Message(NodeRef::Hot(c))) => c,
        other => panic!("field {field}: expected a hot message, got {other:?}"),
    }
}

fn list(n: &ProtoNode, field: u32) -> &[FieldValue] {
    match n.get_field(field) {
        Some(FieldValue::Repeated(items)) => items,
        other => panic!("field {field}: expected a list, got {other:?}"),
    }
}

fn elem(v: &FieldValue) -> &ProtoNode {
    match v {
        FieldValue::Message(NodeRef::Hot(c)) => c,
        other => panic!("expected a hot message element, got {other:?}"),
    }
}

// (1)
#[test]
fn hidden_message_is_absent_without_cold_ref_or_hash_bytes() {
    let k = kinds();
    let arc = order();
    let ship_hash: TreeHash = child(arc.root(), SHIPPING).tree_hash();
    let out = arc
        .select(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .shown();

    assert_eq!(field_numbers(out.root()), vec![ID]);
    assert!(out.root().get_field(SHIPPING).is_none());
    assert_no_cold(&out);
    assert!(!contains(&output_bytes(&out), ship_hash.as_bytes()));
}

// (2)
#[test]
fn hidden_scalar_bytes_string_list_and_map_are_absent_like_messages() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap()
        .shown();
    // id (string), lines (list), tags and notes (maps), amount (scalar), blob (bytes), codes
    // (scalar list) and card (oneof string) are all absent, with nothing in their place,
    // exactly as the hidden message `shipping` is absent in case 1.
    assert_eq!(field_numbers(out.root()), vec![SHIPPING]);
    assert_no_cold(&out);

    let only_scalar = arc
        .select(&mask(vec![vec![f(AMOUNT)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(only_scalar.root()), vec![AMOUNT]);
    assert_eq!(
        only_scalar.root().get_field(AMOUNT),
        Some(&FieldValue::Scalar(Scalar::Uint64(4200)))
    );
}

// (3)
#[test]
fn unknown_fields_dropped_under_path_masks_and_kept_under_whole_message_masks() {
    let k = kinds();
    let arc = order();

    // Path mask through `shipping`: unknown fields dropped at the root and in `shipping`.
    let nested = arc
        .select(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap()
        .shown();
    assert!(nested.root().unknown().is_empty());
    let ship_out = child(nested.root(), SHIPPING);
    assert!(ship_out.unknown().is_empty());
    assert_eq!(field_numbers(ship_out), vec![ADDRESS]);

    // Path mask `id` at the root: root unknown fields dropped.
    let root_path = arc
        .select(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .shown();
    assert!(root_path.root().unknown().is_empty());

    // A path that ends at a message field is still a path mask: `shipping` selected whole
    // keeps its fields and drops its unknown field.
    let whole_ship = arc
        .select(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap()
        .shown();
    assert!(whole_ship.root().unknown().is_empty());
    let ship_out = child(whole_ship.root(), SHIPPING);
    assert!(ship_out.unknown().is_empty());
    assert_eq!(field_numbers(ship_out), vec![ADDRESS, ZIP]);

    // The same holds for a list element and a map value selected whole.
    let element = arc
        .select(&mask(vec![vec![PathStep::index(LINES, 2)]]), &k.table)
        .unwrap()
        .shown();
    let l2 = elem(&list(element.root(), LINES)[2]);
    assert!(l2.unknown().is_empty());
    assert_eq!(field_numbers(l2), vec![SKU, QTY]);
    let entry = arc
        .select(&mask(vec![vec![PathStep::key(NOTES, "a")]]), &k.table)
        .unwrap()
        .shown();
    let Some(FieldValue::Map(entries)) = entry.root().get_field(NOTES) else {
        panic!("expected notes map");
    };
    assert!(elem(&entries[&MapKey::from("a")]).unknown().is_empty());

    // A whole list or map selected by a path drops its elements' unknown fields too.
    let all_lines = arc
        .select(&mask(vec![vec![f(LINES)]]), &k.table)
        .unwrap()
        .shown();
    assert!(
        list(all_lines.root(), LINES)
            .iter()
            .all(|v| elem(v).unknown().is_empty())
    );

    // The whole-message mask (the empty path) keeps everything, unknown fields included.
    let whole = arc.select(&mask(vec![vec![]]), &k.table).unwrap().shown();
    assert_eq!(whole, arc);
    assert_eq!(whole.root().unknown(), arc.root().unknown());
    assert_eq!(whole.tree_hash(), arc.tree_hash());
}

// (4)
#[test]
fn subscript_keeps_index_alignment_with_default_placeholders() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(
            &mask(vec![vec![PathStep::index(LINES, 2), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .shown();
    assert_eq!(field_numbers(out.root()), vec![LINES]);
    let items = list(out.root(), LINES);
    assert_eq!(items.len(), 3);
    assert!(elem(&items[0]).fields().is_empty());
    assert!(elem(&items[1]).fields().is_empty());
    assert_eq!(field_numbers(elem(&items[2])), vec![SKU]);
    assert_eq!(
        elem(&items[2]).get_field(SKU),
        Some(&FieldValue::string("SKU-L2"))
    );

    // Scalar lists use the scalar default as the placeholder.
    let codes = arc
        .select(&mask(vec![vec![PathStep::index(CODES, 1)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(
        list(codes.root(), CODES),
        &[
            FieldValue::Scalar(Scalar::Int32(0)),
            FieldValue::Scalar(Scalar::Int32(8))
        ]
    );
}

// (5)
#[test]
fn out_of_range_index_omits_the_field_without_error() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(&mask(vec![vec![PathStep::index(LINES, 5)]]), &k.table)
        .unwrap();
    assert!(out.nothing_set(), "nothing selected is set: {out:?}");

    let with_other = arc
        .select(
            &mask(vec![vec![PathStep::index(LINES, 5), f(SKU)], vec![f(ID)]]),
            &k.table,
        )
        .unwrap()
        .shown();
    assert_eq!(field_numbers(with_other.root()), vec![ID]);
}

// (6)
#[test]
fn element_with_only_unset_selected_fields_is_omitted_and_list_truncated() {
    let k = kinds();
    let arc = order();

    // L2 has no note: nothing selected is set, so `lines` is omitted entirely.
    let none = arc
        .select(
            &mask(vec![vec![PathStep::index(LINES, 2), f(NOTE)], vec![f(ID)]]),
            &k.table,
        )
        .unwrap()
        .shown();
    assert_eq!(field_numbers(none.root()), vec![ID]);

    // With L0.sku also selected, the list ends at index 0.
    let truncated = arc
        .select(
            &mask(vec![
                vec![PathStep::index(LINES, 0), f(SKU)],
                vec![PathStep::index(LINES, 2), f(NOTE)],
            ]),
            &k.table,
        )
        .unwrap()
        .shown();
    let items = list(truncated.root(), LINES);
    assert_eq!(items.len(), 1);
    assert_eq!(field_numbers(elem(&items[0])), vec![SKU]);
}

// (7)
#[test]
fn map_key_returns_only_that_entry() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(&mask(vec![vec![PathStep::key(TAGS, "k")]]), &k.table)
        .unwrap()
        .shown();
    let Some(FieldValue::Map(entries)) = out.root().get_field(TAGS) else {
        panic!("expected tags map");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries.get(&MapKey::from("k")),
        Some(&FieldValue::string("tag-k"))
    );

    // A path into a message value keeps only that entry, projected.
    let notes = arc
        .select(
            &mask(vec![vec![PathStep::key(NOTES, "a"), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .shown();
    let Some(FieldValue::Map(entries)) = notes.root().get_field(NOTES) else {
        panic!("expected notes map");
    };
    assert_eq!(entries.len(), 1);
    let a = elem(entries.get(&MapKey::from("a")).unwrap());
    assert_eq!(field_numbers(a), vec![SKU]);
    assert!(!contains(&output_bytes(&notes), b"NOTE-B-SKU"));

    // A missing key selects nothing.
    let missing = arc
        .select(&mask(vec![vec![PathStep::key(TAGS, "zzz")]]), &k.table)
        .unwrap();
    assert!(missing.nothing_set(), "{missing:?}");
}

// (8)
#[test]
fn selected_element_never_returns_neighbour_content() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(
            &mask(vec![vec![PathStep::index(LINES, 1), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .shown();
    let items = list(out.root(), LINES);
    assert_eq!(items.len(), 2);
    assert!(elem(&items[0]).fields().is_empty());
    assert_eq!(field_numbers(elem(&items[1])), vec![SKU]);

    let bytes = output_bytes(&out);
    assert!(contains(&bytes, b"SKU-L1"));
    for neighbour in [b"SKU-L0".as_slice(), b"SKU-L2", SECRET_ELEMENT, b"note-l1"] {
        assert!(!contains(&bytes, neighbour), "{:?} leaked", neighbour);
    }
    for i in [0usize, 2] {
        let FieldValue::Message(NodeRef::Hot(n)) = &list(arc.root(), LINES)[i] else {
            unreachable!()
        };
        assert!(!contains(&bytes, n.tree_hash().as_bytes()));
    }
}

// (9)
#[test]
fn planted_secrets_never_appear_in_output_bytes() {
    let k = kinds();
    let arc = order();
    let source_bytes = output_bytes(&arc);
    let secrets = [
        SECRET_FIELD,
        SECRET_UNKNOWN,
        SECRET_ELEMENT,
        SECRET_NESTED_UNKNOWN,
    ];
    for secret in secrets {
        assert!(contains(&source_bytes, secret), "fixture lost a secret");
    }

    let masks = [
        mask(vec![vec![f(ID)], vec![PathStep::index(LINES, 1), f(SKU)]]),
        mask(vec![vec![PathStep::index(LINES, 2)]]),
        mask(vec![vec![f(SHIPPING)], vec![PathStep::key(NOTES, "a")]]),
        mask(vec![
            vec![PathStep::index(LINES, 0), f(SKU)],
            vec![f(AMOUNT)],
        ]),
    ];
    for m in &masks {
        let out = arc.select(m, &k.table).unwrap().shown();
        assert_no_cold(&out);
        let bytes = output_bytes(&out);
        for secret in secrets {
            assert!(!contains(&bytes, secret), "{m:?} leaked {secret:?}");
        }
    }
}

// Cold values: refused without a store, loaded from one, refused when it cannot supply them.

#[test]
fn cold_values_selected_without_a_store_are_refused() {
    let k = kinds();
    let store = MemStore::new();
    let root = order().dehydrate(&store).unwrap();
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();

    for m in [
        mask(vec![vec![PathStep::index(LINES, 1), f(SKU)]]),
        mask(vec![vec![PathStep::key(NOTES, "a"), f(SKU)]]),
        mask(vec![vec![f(SHIPPING)]]),
    ] {
        let err = cold.select(&m, &k.table).unwrap_err();
        assert!(matches!(err, ArcError::ColdNode(_)), "{m:?}: {err:?}");
    }
    // Hidden Cold values are simply absent.
    let ok = cold
        .select(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(ok.root()), vec![ID]);
}

#[test]
fn hydrating_disclosure_matches_the_hot_tree() {
    let k = kinds();
    let hot = order();
    let store = MemStore::new();
    let root = hot.dehydrate(&store).unwrap();
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();
    let opts = DecodeOptions::untrusted();

    for m in [
        mask(vec![vec![PathStep::index(LINES, 2), f(SKU)]]),
        mask(vec![vec![PathStep::key(NOTES, "b")]]),
        mask(vec![vec![f(SHIPPING)], vec![f(ID)]]),
        mask(vec![vec![f(LINES)]]),
    ] {
        let from_store = cold
            .select_hydrating(&m, &k.table, &store, &opts)
            .unwrap()
            .shown();
        assert_no_cold(&from_store);
        assert_eq!(
            from_store,
            hot.select(&m, &k.table).unwrap().shown(),
            "{m:?}"
        );
    }
}

#[test]
fn cold_left_after_hydration_is_an_error_in_lists_and_maps() {
    let k = kinds();
    let missing = TreeHash::sha256([7u8; 32]);
    let mut notes = BTreeMap::new();
    notes.insert(
        MapKey::from("a"),
        FieldValue::Message(NodeRef::cold(missing)),
    );
    let arc = ProtoArc::new(
        RedactionMode::None,
        [
            (
                LINES,
                FieldValue::repeated(vec![
                    msg(line("SKU-L0", 1, None)),
                    FieldValue::Message(NodeRef::cold(missing)),
                ]),
            ),
            (NOTES, FieldValue::map(notes)),
        ]
        .into_iter()
        .collect(),
        vec![],
    );
    let empty = MemStore::new();
    let opts = DecodeOptions::untrusted();

    let list_err = arc
        .select_hydrating(
            &mask(vec![vec![PathStep::index(LINES, 1), f(SKU)]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap_err();
    assert_eq!(list_err, ArcError::MissingBlock(missing));

    let whole_list_err = arc
        .select_hydrating(&mask(vec![vec![f(LINES)]]), &k.table, &empty, &opts)
        .unwrap_err();
    assert_eq!(whole_list_err, ArcError::MissingBlock(missing));

    let map_err = arc
        .select_hydrating(
            &mask(vec![vec![PathStep::key(NOTES, "a")]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap_err();
    assert_eq!(map_err, ArcError::MissingBlock(missing));

    // The unselected Cold element is not loaded: selecting L0 alone succeeds.
    let ok = arc
        .select_hydrating(
            &mask(vec![vec![PathStep::index(LINES, 0), f(SKU)]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap()
        .shown();
    assert_eq!(list(ok.root(), LINES).len(), 1);
}

// Refusals: values and masks that disagree with the field-kind table.

#[test]
fn masks_and_values_that_disagree_with_the_kinds_are_refused() {
    let k = kinds();
    let arc = order();

    let err = arc.select(&mask(vec![vec![f(77)]]), &k.table).unwrap_err();
    assert_eq!(err, ArcError::FieldNotInKinds { field_number: 77 });

    let err = arc
        .select(&mask(vec![vec![PathStep::index(SHIPPING, 0)]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::SubscriptOnSingular {
            field_number: SHIPPING
        }
    );

    let err = arc
        .select(&mask(vec![vec![f(LINES), f(SKU)]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::NotRepeated {
            field_number: LINES
        }
    );

    let err = arc
        .select(&mask(vec![vec![PathStep::key(LINES, "x")]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::NotRepeated {
            field_number: LINES
        }
    );

    let err = arc
        .select(&mask(vec![vec![PathStep::index(TAGS, 0)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::NotAMap { field_number: TAGS });

    let err = arc
        .select(&mask(vec![vec![f(ID), f(1)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::NotAMessage { field_number: ID });

    // `amount` declared as int32 while the tree holds a uint64.
    let mut wrong = kinds().table;
    let root = wrong.root();
    wrong
        .field(
            root,
            AMOUNT,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int32)),
        )
        .unwrap();
    let err = arc
        .select(&mask(vec![vec![f(AMOUNT)]]), &wrong)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::FieldKindMismatch {
            field_number: AMOUNT
        }
    );

    // A MessageId from a larger table is refused when declared.
    let mut small = FieldKindTable::new();
    let small_root = small.root();
    let err = small
        .field(
            small_root,
            1,
            FieldKind::Singular(ValueKind::Message(k.ship)),
        )
        .unwrap_err();
    assert!(matches!(err, ArcError::UnknownMessageKind { .. }));
}

#[test]
fn oneof_members_disclose_like_singular_fields() {
    let k = kinds();
    let arc = order();
    let out = arc
        .select(&mask(vec![vec![f(CARD)], vec![f(IBAN)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(out.root()), vec![CARD]);
}

/// The oneof rule looks only at what would be disclosed: two members of one group in the
/// output are refused, wherever the mask selects them, and members the mask hides never
/// affect the result.
#[test]
fn oneof_conflicts_are_refused_only_in_the_output() {
    let k = kinds();
    let both = ProtoArc::new(
        RedactionMode::None,
        [
            (ID, FieldValue::string("ORD-2")),
            (CARD, FieldValue::string("4111")),
            (IBAN, FieldValue::string("GB00")),
        ]
        .into_iter()
        .collect(),
        vec![],
    );
    let conflict = ArcError::OneofConflict {
        first: CARD,
        second: IBAN,
    };

    // One member selected: disclosed, whatever the hidden member holds.
    let card = both
        .select(&mask(vec![vec![f(CARD)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(card.root()), vec![CARD]);
    let id = both
        .select(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(id.root()), vec![ID]);

    // Both members selected, by path or by the whole-message mask: refused.
    let err = both
        .select(&mask(vec![vec![f(CARD)], vec![f(IBAN)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, conflict);
    let err = both.select(&mask(vec![vec![]]), &k.table).unwrap_err();
    assert_eq!(err, conflict);

    // The same inside a nested message: refused when the message is selected whole, by a
    // path or under the whole-message mask, and disclosed when one member is selected.
    const WRAP: u32 = 1;
    const A: u32 = 10;
    const B: u32 = 11;
    let mut table = FieldKindTable::new();
    let root = table.root();
    let inner = table.message();
    let member = FieldKind::Oneof {
        group: 1,
        value: ValueKind::String,
    };
    table
        .field(root, WRAP, FieldKind::Singular(ValueKind::Message(inner)))
        .unwrap()
        .field(inner, A, member)
        .unwrap()
        .field(inner, B, member)
        .unwrap();
    let nested = ProtoArc::new(
        RedactionMode::None,
        [(
            WRAP,
            msg(node(
                vec![(A, FieldValue::string("a")), (B, FieldValue::string("b"))],
                vec![],
            )),
        )]
        .into_iter()
        .collect(),
        vec![],
    );
    let nested_conflict = ArcError::OneofConflict {
        first: A,
        second: B,
    };
    for m in [mask(vec![vec![f(WRAP)]]), mask(vec![vec![]])] {
        let err = nested.select(&m, &table).unwrap_err();
        assert_eq!(err, nested_conflict, "{m:?}");
    }
    let one = nested
        .select(&mask(vec![vec![f(WRAP), f(A)]]), &table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(child(one.root(), WRAP)), vec![A]);
}

/// A value selected whole is checked against the table all the way down, so the result does
/// not depend on whether the mask names a message or a field inside it.
#[test]
fn whole_selections_are_checked_against_the_kinds_all_the_way_down() {
    let k = kinds();
    let bad_ship = |extra: (u32, FieldValue)| {
        ProtoArc::new(
            RedactionMode::None,
            [(
                SHIPPING,
                msg(node(
                    vec![(ADDRESS, FieldValue::string("1 Quay Street")), extra],
                    vec![],
                )),
            )]
            .into_iter()
            .collect(),
            vec![],
        )
    };

    // `zip` is declared int64; the tree holds a string.
    let wrong_kind = bad_ship((ZIP, FieldValue::string("94110")));
    for m in [mask(vec![vec![f(SHIPPING)]]), mask(vec![vec![]])] {
        let err = wrong_kind.select(&m, &k.table).unwrap_err();
        assert_eq!(
            err,
            ArcError::FieldKindMismatch { field_number: ZIP },
            "{m:?}"
        );
    }
    // Selecting only `address` does not reach `zip`.
    let ok = wrong_kind
        .select(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap()
        .shown();
    assert_eq!(field_numbers(child(ok.root(), SHIPPING)), vec![ADDRESS]);

    // A field the table does not declare, inside a message selected whole.
    let undeclared = bad_ship((40, FieldValue::string("x")));
    let err = undeclared
        .select(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::FieldNotInKinds { field_number: 40 });
}

/// Port of `disclose`'s `None`: a `select` whose paths reach nothing set says so on its
/// result, distinct from a selected message that is present and empty. `disclose`'s empty
/// mask meant "nothing"; an empty `select` now keeps the whole message (case 11 below).
#[test]
fn nothing_set_is_reported_and_distinct_from_an_empty_message() {
    let k = kinds();

    // Selected fields that are all unset.
    let only_id = ProtoArc::new(
        RedactionMode::None,
        [(ID, FieldValue::string("ORD-3"))].into_iter().collect(),
        vec![],
    );
    let none = only_id
        .select(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap();
    assert!(none.nothing_set());
    assert!(none.root().fields().is_empty());

    // The whole-message mask on an empty root selects that empty root.
    let empty = ProtoArc::new(RedactionMode::None, BTreeMap::new(), vec![]);
    let whole = empty.select(&mask(vec![vec![]]), &k.table).unwrap().shown();
    assert!(whole.root().fields().is_empty());
}

// ── Twelve projection cases under NONE and PLAIN_HASH ───────────────────────────────

const PH: RedactionMode = RedactionMode::PlainHash;
const MODES: [RedactionMode; 2] = [RedactionMode::None, PH];
const SSN_PREFIX: &[u8] = b"ssn:900-00-";
const SECRET_W: &[u8] = b"SECRET-W-";

fn node_in(mode: RedactionMode, fields: Vec<(u32, FieldValue)>) -> ProtoNode {
    ProtoNode::new(mode, fields.into_iter().collect(), vec![])
}

fn history_value(i: usize) -> FieldValue {
    FieldValue::Scalar(Scalar::Int64(1000 + i as i64))
}

/// `Order` with 30 `lines`, a 100-element `history`, five `users` with an `ssn` each, the map
/// `m` of `Entry { v, w }`, a oneof member (`card`), a nested message and scalars, built in
/// `mode` with no unknown fields (the unknown-field cases are in their own test).
fn big_order(mode: RedactionMode) -> ProtoArc {
    let lines = (0..30)
        .map(|i| {
            msg(node_in(
                mode,
                vec![
                    (SKU, FieldValue::string(format!("SKU-{i:02}"))),
                    (QTY, FieldValue::Scalar(Scalar::Uint32(i))),
                    (NOTE, FieldValue::string(format!("note-{i:02}"))),
                ],
            ))
        })
        .collect();
    let users = (0..5)
        .map(|i| {
            msg(node_in(
                mode,
                vec![
                    (NAME, FieldValue::string(format!("user-{i}"))),
                    (
                        SSN,
                        FieldValue::string(format!(
                            "{}{i:04}",
                            std::str::from_utf8(SSN_PREFIX).unwrap()
                        )),
                    ),
                ],
            ))
        })
        .collect();
    let mut m = BTreeMap::new();
    for key in ["a", "b", "c"] {
        m.insert(
            MapKey::from(key),
            msg(node_in(
                mode,
                vec![
                    (ENTRY_V, FieldValue::string(format!("v-{key}"))),
                    (
                        ENTRY_W,
                        FieldValue::string(format!(
                            "{}{key}",
                            std::str::from_utf8(SECRET_W).unwrap()
                        )),
                    ),
                ],
            )),
        );
    }
    let mut tags = BTreeMap::new();
    tags.insert(MapKey::from("k"), FieldValue::string("tag-k"));
    tags.insert(MapKey::from("other"), FieldValue::string("tag-other"));
    ProtoArc::from_node(Arc::new(node_in(
        mode,
        vec![
            (ID, FieldValue::string("ORD-BIG")),
            (LINES, FieldValue::repeated(lines)),
            (
                SHIPPING,
                msg(node_in(
                    mode,
                    vec![
                        (ADDRESS, FieldValue::string("1 Quay Street")),
                        (ZIP, FieldValue::Scalar(Scalar::Int64(94110))),
                    ],
                )),
            ),
            (TAGS, FieldValue::map(tags)),
            (AMOUNT, FieldValue::Scalar(Scalar::Uint64(4200))),
            (BLOB, FieldValue::bytes(SECRET_FIELD)),
            (
                CODES,
                FieldValue::repeated(vec![
                    FieldValue::Scalar(Scalar::Int32(7)),
                    FieldValue::Scalar(Scalar::Int32(8)),
                ]),
            ),
            (CARD, FieldValue::string("4111")),
            (
                HISTORY,
                FieldValue::repeated((0..100).map(history_value).collect()),
            ),
            (USERS, FieldValue::repeated(users)),
            (M, FieldValue::map(m)),
        ],
    )))
}

fn path(steps: Vec<PathStep>) -> FieldPath {
    FieldPath::new(steps)
}

fn wild(n: u32) -> PathStep {
    PathStep::wildcard(n)
}

fn range(n: u32, start: Option<i64>, end: Option<i64>) -> PathStep {
    PathStep::range(
        n,
        IndexRange {
            start,
            end,
            inclusive: false,
        },
    )
}

fn is_stub(v: Option<&FieldValue>) -> bool {
    matches!(v, Some(FieldValue::Stub(_)))
}

fn chunk_stub(v: &FieldValue) -> bool {
    matches!(v, FieldValue::Stub(s) if s.kind() == StubKind::Chunk)
}

fn element_stub(v: &FieldValue) -> bool {
    matches!(v, FieldValue::Stub(s) if matches!(s.kind(), StubKind::Value(_)))
}

/// Structural equality: `ProtoArc`'s `==` compares roots, which a `PLAIN_HASH` stub keeps, so
/// the tests compare the trees themselves.
fn same_node(a: &ProtoNode, b: &ProtoNode) -> bool {
    a.kind() == b.kind()
        && a.mode() == b.mode()
        && a.unknown() == b.unknown()
        && a.fields().len() == b.fields().len()
        && a.fields()
            .iter()
            .zip(b.fields())
            .all(|((ka, va), (kb, vb))| ka == kb && same_value(va, vb))
}

fn same_value(a: &FieldValue, b: &FieldValue) -> bool {
    match (a, b) {
        (FieldValue::Message(NodeRef::Hot(x)), FieldValue::Message(NodeRef::Hot(y))) => {
            same_node(x, y)
        }
        (FieldValue::Repeated(x), FieldValue::Repeated(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| same_value(p, q))
        }
        (FieldValue::Map(x), FieldValue::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((kp, p), (kq, q))| kp == kq && same_value(p, q))
        }
        (FieldValue::Message(NodeRef::Hot(_)), _) | (_, FieldValue::Message(NodeRef::Hot(_))) => {
            false
        }
        _ => a == b,
    }
}

fn same(a: &ProtoArc, b: &ProtoArc) -> bool {
    same_node(a.root(), b.root())
}

/// Under `PLAIN_HASH` the root is unchanged; under `NONE` there is nothing to check here.
fn root_kept(mode: RedactionMode, before: &ProtoArc, after: &ProtoArc) {
    if mode == PH {
        assert_eq!(after.tree_hash(), before.tree_hash(), "the root moved");
    }
}

/// Under `PLAIN_HASH` every root field except `kept` is a stub; under `NONE` only `kept`
/// are present.
fn only_fields(mode: RedactionMode, out: &ProtoArc, kept: &[u32]) {
    match mode {
        PH => {
            for (n, v) in out.root().fields() {
                assert_eq!(
                    !kept.contains(n),
                    matches!(v, FieldValue::Stub(_)),
                    "field {n}: {v:?}"
                );
            }
        }
        _ => assert_eq!(field_numbers(out.root()), kept),
    }
}

/// The chunks of `history`: (start, count) of each collection leaf.
fn history_chunks(arc: &ProtoArc) -> Vec<(usize, usize)> {
    let levels = arc
        .root()
        .list_levels(&Sha256Alg::new(), HISTORY)
        .unwrap()
        .expect("history is a list collection");
    let shape = levels.shape();
    (0..shape.leaf_count())
        .map(|l| shape.leaf_elements(l))
        .collect()
}

/// A store that keeps every block, so a test can read them all back.
#[derive(Default)]
struct Recorder(Mutex<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for Recorder {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.lock().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.lock().unwrap().insert(hash, bytes);
        Ok(())
    }
}

impl Recorder {
    fn holds(&self, needle: &[u8]) -> bool {
        self.0
            .lock()
            .unwrap()
            .values()
            .any(|b| b.windows(needle.len()).any(|w| w == needle))
    }
}

// (1)
#[test]
fn a7_1_wildcard_keeps_only_sku_in_every_line() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let out = arc
            .select(&[path(vec![wild(LINES), f(SKU)])], &k.table)
            .unwrap();
        assert!(!out.nothing_set());
        root_kept(mode, &arc, &out);
        only_fields(mode, &out, &[LINES]);
        let items = list(out.root(), LINES);
        assert_eq!(items.len(), 30, "{mode}");
        for (i, item) in items.iter().enumerate() {
            let line = elem(item);
            assert_eq!(
                line.get_field(SKU),
                Some(&FieldValue::string(format!("SKU-{i:02}")))
            );
            match mode {
                PH => {
                    assert!(is_stub(line.get_field(QTY)) && is_stub(line.get_field(NOTE)));
                }
                _ => assert_eq!(field_numbers(line), vec![SKU]),
            }
        }
    }
}

// (2)
#[test]
fn a7_2_range_keeps_the_last_ten_at_their_original_positions() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let out = arc
            .select(&[path(vec![range(HISTORY, Some(-10), None)])], &k.table)
            .unwrap();
        root_kept(mode, &arc, &out);
        only_fields(mode, &out, &[HISTORY]);
        let items = list(out.root(), HISTORY);
        assert_eq!(items.len(), 100, "{mode}");
        for (i, item) in items.iter().enumerate().skip(90) {
            assert_eq!(item, &history_value(i));
        }
        match mode {
            PH => {
                // Every hidden position is a stub; a wholly hidden chunk is one chunk stub
                // repeated at its positions, so there is one stub per hidden chunk.
                let mut chunk_stubs = Vec::new();
                for (start, count) in history_chunks(&arc) {
                    let span = &items[start..start + count];
                    if start + count <= 90 {
                        assert!(span.iter().all(chunk_stub), "chunk at {start}");
                        assert!(span.iter().all(|v| v == &span[0]), "chunk at {start}");
                        chunk_stubs.push(span[0].clone());
                    } else if start < 90 {
                        for (offset, v) in span.iter().enumerate() {
                            assert_eq!(element_stub(v), start + offset < 90, "{}", start + offset);
                        }
                    }
                }
                chunk_stubs.dedup();
                assert_eq!(chunk_stubs.len(), 90 / COLLECTION_CHUNK_SIZE);
                let stubs = items[..90].iter().filter(|v| element_stub(v)).count();
                assert_eq!(stubs, 90 % COLLECTION_CHUNK_SIZE);
            }
            _ => {
                assert!(
                    items[..90]
                        .iter()
                        .all(|v| v == &FieldValue::Scalar(Scalar::Int64(0)))
                );
            }
        }
    }
}

// (3)
#[test]
fn a7_3_drop_leaves_no_ssn_in_stored_blocks() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let control = Recorder::default();
        arc.dehydrate(&control).unwrap();
        assert!(control.holds(SSN_PREFIX), "the fixture lost its ssns");

        let out = arc
            .drop(&[path(vec![wild(USERS), f(SSN)])], &k.table)
            .unwrap();
        root_kept(mode, &arc, &out);
        let store = Recorder::default();
        out.dehydrate(&store).unwrap();
        assert!(
            !store.holds(SSN_PREFIX),
            "{mode}: an ssn is in a stored block"
        );
        for (i, user) in list(out.root(), USERS).iter().enumerate() {
            let user = elem(user);
            assert_eq!(
                user.get_field(NAME),
                Some(&FieldValue::string(format!("user-{i}")))
            );
            match mode {
                PH => assert!(is_stub(user.get_field(SSN))),
                _ => assert_eq!(field_numbers(user), vec![NAME]),
            }
        }
        // Everything else is kept.
        assert_eq!(out.root().fields().len(), arc.root().fields().len());
    }
}

// (4)
#[test]
fn a7_4_one_mask_equals_the_chain() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let users = path(vec![f(USERS)]);
        let ssn = path(vec![wild(USERS), f(SSN)]);
        let once = arc
            .apply(&Mask::new(vec![users.clone()], vec![ssn.clone()]), &k.table)
            .unwrap();
        let chained = arc
            .select(&[users], &k.table)
            .unwrap()
            .drop(&[ssn], &k.table)
            .unwrap();
        assert_eq!(once.tree_hash(), chained.tree_hash(), "{mode}");
        assert!(same(&once, &chained), "{mode}");
        assert_eq!(once.nothing_set(), chained.nothing_set());
        root_kept(mode, &arc, &once);
    }
}

// (5)
#[test]
fn a7_5_chained_ranges_index_original_positions() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let out = arc
            .select(&[path(vec![range(HISTORY, Some(-10), None)])], &k.table)
            .unwrap()
            .select(&[path(vec![range(HISTORY, Some(95), None)])], &k.table)
            .unwrap();
        root_kept(mode, &arc, &out);
        let items = list(out.root(), HISTORY);
        assert_eq!(items.len(), 100, "{mode}");
        for (i, item) in items.iter().enumerate() {
            if i >= 95 {
                assert_eq!(item, &history_value(i));
            } else if mode == PH {
                assert!(matches!(item, FieldValue::Stub(_)), "{i}: {item:?}");
            } else {
                assert_eq!(item, &FieldValue::Scalar(Scalar::Int64(0)), "{i}");
            }
        }
    }
}

// (6)
#[test]
fn a7_6_a_drop_outside_every_select_has_no_effect() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let users = path(vec![f(USERS)]);
        let plain = arc.select(std::slice::from_ref(&users), &k.table).unwrap();
        for drop in [
            vec![path(vec![f(SHIPPING)])],
            vec![
                path(vec![wild(LINES), f(SKU)]),
                path(vec![PathStep::index(HISTORY, 3)]),
            ],
            // Inside the selected field, but past its end.
            vec![path(vec![PathStep::index(USERS, 99), f(SSN)])],
            // A shape the field would refuse, never reached.
            vec![path(vec![PathStep::index(SHIPPING, 0)])],
        ] {
            let out = arc
                .apply(&Mask::new(vec![users.clone()], drop.clone()), &k.table)
                .unwrap();
            assert!(same(&out, &plain), "{mode}: {drop:?}");
        }
    }
}

// (8)
#[test]
fn a7_8_map_wildcard_keeps_only_v_in_every_entry() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let out = arc
            .select(&[path(vec![wild(M), f(ENTRY_V)])], &k.table)
            .unwrap();
        root_kept(mode, &arc, &out);
        only_fields(mode, &out, &[M]);
        let Some(FieldValue::Map(entries)) = out.root().get_field(M) else {
            panic!("expected the map");
        };
        assert_eq!(entries.len(), 3);
        for (key, v) in entries.iter() {
            let entry = elem(v);
            let MapKey::String(name) = key else {
                panic!("string keys")
            };
            assert_eq!(
                entry.get_field(ENTRY_V),
                Some(&FieldValue::string(format!("v-{name}")))
            );
            match mode {
                PH => assert!(is_stub(entry.get_field(ENTRY_W))),
                _ => assert_eq!(field_numbers(entry), vec![ENTRY_V]),
            }
        }
        assert!(!contains(&output_bytes(&out), SECRET_W), "{mode}");
    }
}

// (9)
#[test]
fn a7_9_drop_of_a_cold_value_stubs_it_and_select_of_one_needs_a_store() {
    let k = kinds();
    for mode in MODES {
        let hot = big_order(mode);
        let store = MemStore::new();
        let root = hot.dehydrate(&store).unwrap();
        let cold = ProtoArc::from_cold(root, &store, mode).unwrap();
        assert!(matches!(
            cold.root().get_field(SHIPPING),
            Some(FieldValue::Message(NodeRef::Cold(_)))
        ));
        assert!(matches!(
            cold.root().get_field(HISTORY),
            Some(FieldValue::ColdRepeated(_))
        ));

        // Selecting a Cold value with no store is an error.
        let err = cold
            .select(&[path(vec![f(SHIPPING)])], &k.table)
            .unwrap_err();
        assert!(matches!(err, ArcError::ColdNode(_)), "{mode}: {err:?}");
        let err = cold
            .select(&[path(vec![PathStep::index(HISTORY, 0)])], &k.table)
            .unwrap_err();
        assert!(matches!(err, ArcError::ColdList(_)), "{mode}: {err:?}");
        let err = cold
            .select(&[path(vec![PathStep::index(USERS, 0), f(NAME)])], &k.table)
            .unwrap_err();
        // Five users are an inline list of Cold message references.
        assert!(matches!(err, ArcError::ColdNode(_)), "{mode}: {err:?}");

        // Dropping Cold values needs no store: under PLAIN_HASH each becomes its stub, by the
        // digest the parent already holds; under NONE each is omitted.
        let selected = vec![
            path(vec![f(ID)]),
            path(vec![f(SHIPPING)]),
            path(vec![f(HISTORY)]),
            path(vec![f(USERS)]),
        ];
        let dropped = vec![
            path(vec![f(SHIPPING)]),
            path(vec![f(HISTORY)]),
            path(vec![f(USERS)]),
        ];
        let out = cold.apply(&Mask::new(selected, dropped), &k.table).unwrap();
        root_kept(mode, &hot, &out);
        only_fields(mode, &out, &[ID]);
        if mode == PH {
            let ship_hash = child(hot.root(), SHIPPING).tree_hash();
            let Some(FieldValue::Stub(stub)) = out.root().get_field(SHIPPING) else {
                panic!("shipping is a stub");
            };
            assert_eq!(
                stub.get(protoarc_tree::AlgorithmId::SHA256),
                Some(ship_hash)
            );
        }
    }
}

// (10)
#[test]
fn a7_10_none_lists_keep_original_indices_with_default_placeholders() {
    let k = kinds();
    let arc = big_order(RedactionMode::None);
    let out = arc
        .select(&[path(vec![PathStep::index(LINES, 2), f(SKU)])], &k.table)
        .unwrap();
    let items = list(out.root(), LINES);
    assert_eq!(items.len(), 3);
    assert!(elem(&items[0]).fields().is_empty());
    assert!(elem(&items[1]).fields().is_empty());
    assert_eq!(field_numbers(elem(&items[2])), vec![SKU]);

    let out = arc
        .select(&[path(vec![PathStep::index(HISTORY, 5)])], &k.table)
        .unwrap();
    let mut expected = vec![FieldValue::Scalar(Scalar::Int64(0)); 5];
    expected.push(history_value(5));
    assert_eq!(list(out.root(), HISTORY), expected.as_slice());

    // A drop under NONE leaves a placeholder before a kept element and shortens the list
    // after the last kept one.
    let out = arc
        .drop(
            &[
                path(vec![PathStep::index(CODES, 0)]),
                path(vec![range(HISTORY, Some(98), None)]),
            ],
            &k.table,
        )
        .unwrap();
    assert_eq!(
        list(out.root(), CODES),
        &[
            FieldValue::Scalar(Scalar::Int32(0)),
            FieldValue::Scalar(Scalar::Int32(8))
        ]
    );
    assert_eq!(list(out.root(), HISTORY).len(), 98);
}

// (11)
#[test]
fn a7_11_an_empty_mask_keeps_everything_and_nothing_set_is_reported() {
    let k = kinds();
    // An empty Mask keeps the whole message, unknown fields included.
    let with_unknown = order();
    let whole = with_unknown.apply(&Mask::default(), &k.table).unwrap();
    assert!(!whole.nothing_set());
    assert_eq!(whole.arc(), &with_unknown);
    assert_eq!(whole.root().unknown(), with_unknown.root().unknown());
    for mode in MODES {
        let arc = big_order(mode);
        let whole = arc.apply(&Mask::default(), &k.table).unwrap();
        assert!(!whole.nothing_set());
        assert!(
            whole.ptr_eq(&arc),
            "{mode}: nothing changed, so the root is shared"
        );

        // Nothing selected is set: the result says so.
        let only_id = ProtoArc::new(
            mode,
            [(ID, FieldValue::string("ORD-3"))].into_iter().collect(),
            vec![],
        );
        let none = only_id
            .select(&[path(vec![f(SHIPPING), f(ADDRESS)])], &k.table)
            .unwrap();
        assert!(none.nothing_set(), "{mode}");
        root_kept(mode, &only_id, &none);
        only_fields(mode, &none, &[]);

        // A selected message that is present and empty is not "nothing set".
        let empty_ship = ProtoArc::new(
            mode,
            [
                (ID, FieldValue::string("ORD-4")),
                (SHIPPING, msg(node_in(mode, vec![]))),
            ]
            .into_iter()
            .collect(),
            vec![],
        );
        let present = empty_ship
            .select(&[path(vec![f(SHIPPING)])], &k.table)
            .unwrap();
        assert!(!present.nothing_set(), "{mode}");
        assert!(child(present.root(), SHIPPING).fields().is_empty());
    }
}

// (12)
#[test]
fn a7_12_single_elements_inside_a_scalar_chunk_stub_alone() {
    let k = kinds();
    let arc = big_order(PH);
    let chunks = history_chunks(&arc);
    let (c_start, c_count) = chunks[1];
    assert!(
        c_start < 20 && 20 < c_start + c_count,
        "position 20 is in chunk 1"
    );

    // drop of one element: only it is a stub.
    let out = arc
        .drop(&[path(vec![PathStep::index(HISTORY, 20)])], &k.table)
        .unwrap();
    root_kept(PH, &arc, &out);
    for (i, v) in list(out.root(), HISTORY).iter().enumerate() {
        if i == 20 {
            let FieldValue::Stub(s) = v else {
                panic!("position 20 is a stub")
            };
            assert_eq!(
                s.kind(),
                StubKind::Value(protoarc_tree::FieldKindTag::Int64)
            );
        } else {
            assert_eq!(v, &history_value(i), "{i}");
        }
    }

    // select of one element: its chunk neighbours are element stubs, every other chunk is
    // one chunk stub.
    let out = arc
        .select(&[path(vec![PathStep::index(HISTORY, 20)])], &k.table)
        .unwrap();
    root_kept(PH, &arc, &out);
    let items = list(out.root(), HISTORY);
    for (chunk, &(start, count)) in chunks.iter().enumerate() {
        let span = &items[start..start + count];
        if chunk == 1 {
            for (offset, v) in span.iter().enumerate() {
                if start + offset == 20 {
                    assert_eq!(v, &history_value(20));
                } else {
                    assert!(element_stub(v), "{}: {v:?}", start + offset);
                }
            }
        } else {
            assert!(
                span.iter().all(|v| chunk_stub(v) && v == &span[0]),
                "chunk {chunk}"
            );
        }
    }

    // drop of a whole chunk: one chunk stub.
    let out = arc
        .drop(
            &[path(vec![range(
                HISTORY,
                Some(c_start as i64),
                Some((c_start + c_count) as i64),
            )])],
            &k.table,
        )
        .unwrap();
    root_kept(PH, &arc, &out);
    let items = list(out.root(), HISTORY);
    let span = &items[c_start..c_start + c_count];
    assert!(span.iter().all(|v| chunk_stub(v) && v == &span[0]));
    assert_eq!(
        items
            .iter()
            .filter(|v| matches!(v, FieldValue::Stub(_)))
            .count(),
        c_count
    );
}

/// Unknown fields: kept under the whole-message mask in both modes; under any other
/// `select`, left out under `NONE` and refused under `PLAIN_HASH`, whose unknown-field section
/// has no stub form (`SPEC.md` §4.4).
#[test]
fn unknown_fields_by_mode() {
    let k = kinds();
    let none = order();
    let out = none.select(&mask(vec![vec![f(ID)]]), &k.table).unwrap();
    assert!(out.root().unknown().is_empty());
    let out = none.drop(&mask(vec![vec![f(BLOB)]]), &k.table).unwrap();
    assert_eq!(out.root().unknown(), none.root().unknown());

    let ph = none.rebuilt_in(PH).unwrap();
    let kept = ph.drop(&mask(vec![vec![f(BLOB)]]), &k.table).unwrap();
    assert_eq!(kept.root().unknown(), ph.root().unknown());
    assert_eq!(kept.tree_hash(), ph.tree_hash());
    for m in [
        mask(vec![vec![f(ID)]]),
        // `shipping` carries an unknown field of its own.
        mask(vec![vec![f(SHIPPING)]]),
    ] {
        let err = ph.select(&m, &k.table).unwrap_err();
        assert!(
            matches!(err, ArcError::UnsupportedInMode { mode: PH, .. }),
            "{m:?}: {err:?}"
        );
    }
}

/// The oneof member of the fixture in both modes: one member kept, the other absent; two
/// members in the output refused.
#[test]
fn oneof_members_in_both_modes() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let out = arc
            .select(&[path(vec![f(CARD)]), path(vec![f(IBAN)])], &k.table)
            .unwrap();
        only_fields(mode, &out, &[CARD]);
        let dropped = arc.drop(&[path(vec![f(CARD)])], &k.table).unwrap();
        root_kept(mode, &arc, &dropped);
        assert!(!contains(&output_bytes(&dropped), b"4111"), "{mode}");

        let both = ProtoArc::new(
            mode,
            [
                (CARD, FieldValue::string("4111")),
                (IBAN, FieldValue::string("GB00")),
            ]
            .into_iter()
            .collect(),
            vec![],
        );
        let err = both.apply(&Mask::default(), &k.table).unwrap_err();
        assert_eq!(
            err,
            ArcError::OneofConflict {
                first: CARD,
                second: IBAN
            }
        );
        let one = both.drop(&[path(vec![f(IBAN)])], &k.table).unwrap();
        only_fields(mode, &one, &[CARD]);
    }
}

/// `apply_with` stubs under every algorithm given, so the root is unchanged under each.
#[test]
fn stubs_carry_every_algorithm_given() {
    let k = kinds();
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let arc = big_order(PH);
    let roots = arc.roots(&algs).unwrap();
    let out = arc
        .apply_with(
            &Mask::selecting(vec![
                path(vec![wild(LINES), f(SKU)]),
                path(vec![range(HISTORY, Some(-10), None)]),
                path(vec![PathStep::key(M, "a"), f(ENTRY_V)]),
            ]),
            &k.table,
            &algs,
        )
        .unwrap();
    assert_eq!(out.roots(&algs).unwrap(), roots);
    let store = Recorder::default();
    out.dehydrate_with(&algs, &store).unwrap();
    assert!(!store.holds(SSN_PREFIX) && !store.holds(SECRET_W) && !store.holds(SECRET_FIELD));
}

/// Hydrating verbs load what they keep and match the hot tree, in both modes.
#[test]
fn hydrating_verbs_match_the_hot_tree_in_both_modes() {
    let k = kinds();
    let opts = DecodeOptions::untrusted();
    for mode in MODES {
        let hot = big_order(mode);
        let store = MemStore::new();
        let root = hot.dehydrate(&store).unwrap();
        let cold = ProtoArc::from_cold(root, &store, mode).unwrap();
        for m in [
            Mask::selecting(vec![path(vec![wild(LINES), f(SKU)])]),
            Mask::selecting(vec![path(vec![range(HISTORY, Some(-10), None)])]),
            Mask::new(
                vec![path(vec![f(USERS)]), path(vec![f(M)])],
                vec![path(vec![wild(USERS), f(SSN)])],
            ),
            Mask::dropping(vec![path(vec![wild(M), f(ENTRY_W)])]),
        ] {
            let from_store = cold.apply_hydrating(&m, &k.table, &store, &opts).unwrap();
            let from_hot = hot.apply(&m, &k.table).unwrap();
            assert_eq!(from_store.tree_hash(), from_hot.tree_hash(), "{mode} {m:?}");
            root_kept(mode, &hot, &from_store);
            assert!(same(&from_store, &from_hot), "{mode} {m:?}");
        }
    }
}

// ── Additional projection edge cases ─────────────────────────────────────────────────

/// `nothing_set` is decided by `select` alone: a `drop` covering the whole `select` leaves it
/// `false`, as the chain does. Inside a nested message the single `Mask` hides the message
/// whole, where the chain's `select` already kept it (the exception the module doc names).
#[test]
fn a_drop_covering_the_whole_select_leaves_nothing_set_false() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let shipping = path(vec![f(SHIPPING)]);
        let once = arc
            .apply(
                &Mask::new(vec![shipping.clone()], vec![shipping.clone()]),
                &k.table,
            )
            .unwrap();
        let chained = arc
            .select(std::slice::from_ref(&shipping), &k.table)
            .unwrap()
            .drop(std::slice::from_ref(&shipping), &k.table)
            .unwrap();
        assert!(!once.nothing_set(), "{mode}");
        assert_eq!(once, chained, "{mode}");
        assert!(same(&once, &chained), "{mode}");
        root_kept(mode, &arc, &once);

        let address = path(vec![f(SHIPPING), f(ADDRESS)]);
        let once = arc
            .apply(
                &Mask::new(vec![address.clone()], vec![address.clone()]),
                &k.table,
            )
            .unwrap();
        assert!(!once.nothing_set(), "{mode}");
        let chained = arc
            .select(std::slice::from_ref(&address), &k.table)
            .unwrap()
            .drop(std::slice::from_ref(&address), &k.table)
            .unwrap();
        match mode {
            PH => {
                assert_eq!(once.tree_hash(), chained.tree_hash());
                assert!(is_stub(once.root().get_field(SHIPPING)));
            }
            _ => assert!(once.root().fields().is_empty()),
        }
        let kept = child(chained.root(), SHIPPING);
        match mode {
            PH => assert!(
                kept.fields()
                    .values()
                    .all(|v| matches!(v, FieldValue::Stub(_)))
            ),
            _ => assert!(kept.fields().is_empty()),
        }
    }
}

/// No plaintext element of `history` is left in `arc`.
fn no_history_value(arc: &ProtoArc) -> bool {
    match arc.root().get_field(HISTORY) {
        None | Some(FieldValue::Stub(_)) => true,
        Some(FieldValue::Repeated(items)) => items.iter().all(|v| matches!(v, FieldValue::Stub(_))),
        Some(other) => panic!("history is {other:?}"),
    }
}

/// Under `NONE` a chained verb reads the placeholders of a shortened list as absent and
/// resolves ranges against the original length, so a chain whose first step shortens the
/// list gives what the single `Mask` gives. (Under `PLAIN_HASH` the list keeps its length and
/// the positions are stubs, which stand for set values, so `nothing_set` stays `false` there.)
#[test]
fn chained_none_verbs_after_a_shortening_select_keep_original_positions() {
    let k = kinds();
    let history = |step| vec![path(vec![step])];
    for mode in MODES {
        let arc = big_order(mode);
        // A placeholder is not a value.
        let out = arc
            .select(&history(PathStep::index(HISTORY, 5)), &k.table)
            .unwrap()
            .select(&history(PathStep::index(HISTORY, 0)), &k.table)
            .unwrap();
        assert!(no_history_value(&out), "{mode}");
        assert_eq!(out.nothing_set(), mode != PH, "{mode}");
        // Negative and open-ended ranges resolve against the original length.
        for (first, second) in [
            (
                range(HISTORY, Some(0), Some(10)),
                range(HISTORY, Some(-10), None),
            ),
            (
                range(HISTORY, None, Some(10)),
                range(HISTORY, Some(-1), None),
            ),
        ] {
            let out = arc
                .select(&history(first), &k.table)
                .unwrap()
                .select(&history(second), &k.table)
                .unwrap();
            root_kept(mode, &arc, &out);
            assert!(no_history_value(&out), "{mode}");
            assert_eq!(out.nothing_set(), mode != PH, "{mode}");
        }
        // What is kept keeps its original positions, and a later drop past it does nothing.
        let first = arc
            .select(&history(range(HISTORY, None, Some(10))), &k.table)
            .unwrap()
            .select(&history(range(HISTORY, Some(5), None)), &k.table)
            .unwrap();
        let once = arc
            .select(&history(range(HISTORY, Some(5), Some(10))), &k.table)
            .unwrap();
        assert!(same(&first, &once), "{mode}");
        let dropped = first
            .drop(&history(range(HISTORY, Some(-1), None)), &k.table)
            .unwrap();
        assert!(same(&dropped, &once), "{mode}");

        // A message list kept whole keeps its placeholders for the next verb.
        let out = arc
            .select(&history(PathStep::index(LINES, 3)), &k.table)
            .unwrap()
            .select(&[path(vec![f(LINES)])], &k.table)
            .unwrap()
            .select(&history(PathStep::index(LINES, 0)), &k.table)
            .unwrap();
        if mode != PH {
            assert!(out.nothing_set());
        }
    }
}

/// A `drop` path naming a field number held in the unknown section, or one the kinds do not
/// declare, is refused in both modes rather than doing nothing.
#[test]
fn drops_of_unknown_or_undeclared_fields_are_refused() {
    let k = kinds();
    let none = order();
    let ph = none.rebuilt_in(PH).unwrap();
    let mut declared = k.table.clone();
    declared
        .field(declared.root(), 99, FieldKind::Singular(ValueKind::String))
        .unwrap();
    for arc in [&none, &ph] {
        for table in [&k.table, &declared] {
            assert_eq!(
                arc.drop(&mask(vec![vec![f(99)]]), table).unwrap_err(),
                ArcError::DropOfUnknownField { field_number: 99 }
            );
        }
        assert_eq!(
            arc.drop(&mask(vec![vec![f(77)]]), &k.table).unwrap_err(),
            ArcError::FieldNotInKinds { field_number: 77 }
        );
        // Inside a kept message: `shipping` holds unknown field 15.
        assert_eq!(
            arc.apply(
                &Mask::new(
                    mask(vec![vec![f(SHIPPING)]]),
                    mask(vec![vec![f(SHIPPING), f(15)]])
                ),
                &k.table
            )
            .unwrap_err(),
            ArcError::DropOfUnknownField { field_number: 15 }
        );
    }
}

/// A chain whose second verb hides the rest of a partly hidden chunk leaves one chunk stub
/// there, as one pass does.
#[test]
fn a_chain_that_completes_a_hidden_chunk_leaves_one_chunk_stub() {
    let k = kinds();
    for mode in MODES {
        let arc = big_order(mode);
        let tail = path(vec![range(HISTORY, Some(-10), None)]);
        let rest = path(vec![range(HISTORY, Some(90), Some(96))]);
        let once = arc
            .apply(&Mask::new(vec![tail.clone()], vec![rest.clone()]), &k.table)
            .unwrap();
        let chained = arc
            .select(&[tail], &k.table)
            .unwrap()
            .drop(&[rest], &k.table)
            .unwrap();
        assert!(same(&once, &chained), "{mode}");
        assert_eq!(once, chained, "{mode}");
        root_kept(mode, &arc, &chained);
        if mode == PH {
            let items = list(chained.root(), HISTORY);
            let (start, count) = history_chunks(&arc)
                .into_iter()
                .find(|(s, c)| (*s..s + c).contains(&90))
                .unwrap();
            assert_eq!((start, count), (80, 16));
            let span = &items[start..start + count];
            assert!(span.iter().all(chunk_stub), "{span:?}");
            assert!(span.iter().all(|v| v == &span[0]));
        }
    }
}
