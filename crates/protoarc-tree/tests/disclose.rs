//! `ProtoArc::disclose`: the nine E4.A1 cases on hand-built fixtures, plus refusals and the
//! `Cold`-value rules.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    ArcError, DecodeOptions, FieldKind, FieldKindTable, FieldMask, FieldPath, FieldValue, MapKey,
    MemStore, MessageId, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar, ScalarKind,
    TreeHash, UnknownField, ValueKind, WireType, encode_node_block,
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

fn mask(paths: Vec<Vec<PathStep>>) -> FieldMask {
    FieldMask::new(paths.into_iter().map(FieldPath::new).collect())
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
        .disclose(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .expect("something disclosed");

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
        .disclose(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    // id (string), lines (list), tags and notes (maps), amount (scalar), blob (bytes), codes
    // (scalar list) and card (oneof string) are all absent, with nothing in their place,
    // exactly as the hidden message `shipping` is absent in case 1.
    assert_eq!(field_numbers(out.root()), vec![SHIPPING]);
    assert_no_cold(&out);

    let only_scalar = arc
        .disclose(&mask(vec![vec![f(AMOUNT)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
        .disclose(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert!(nested.root().unknown().is_empty());
    let ship_out = child(nested.root(), SHIPPING);
    assert!(ship_out.unknown().is_empty());
    assert_eq!(field_numbers(ship_out), vec![ADDRESS]);

    // Path mask `id` at the root: root unknown fields dropped.
    let root_path = arc
        .disclose(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert!(root_path.root().unknown().is_empty());

    // A path that ends at a message field is still a path mask: `shipping` selected whole
    // keeps its fields and drops its unknown field.
    let whole_ship = arc
        .disclose(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert!(whole_ship.root().unknown().is_empty());
    let ship_out = child(whole_ship.root(), SHIPPING);
    assert!(ship_out.unknown().is_empty());
    assert_eq!(field_numbers(ship_out), vec![ADDRESS, ZIP]);

    // The same holds for a list element and a map value selected whole.
    let element = arc
        .disclose(&mask(vec![vec![PathStep::index(LINES, 2)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    let l2 = elem(&list(element.root(), LINES)[2]);
    assert!(l2.unknown().is_empty());
    assert_eq!(field_numbers(l2), vec![SKU, QTY]);
    let entry = arc
        .disclose(&mask(vec![vec![PathStep::key(NOTES, "a")]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    let Some(FieldValue::Map(entries)) = entry.root().get_field(NOTES) else {
        panic!("expected notes map");
    };
    assert!(elem(&entries[&MapKey::from("a")]).unknown().is_empty());

    // A whole list or map selected by a path drops its elements' unknown fields too.
    let all_lines = arc
        .disclose(&mask(vec![vec![f(LINES)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert!(
        list(all_lines.root(), LINES)
            .iter()
            .all(|v| elem(v).unknown().is_empty())
    );

    // The whole-message mask (the empty path) keeps everything, unknown fields included.
    let whole = arc
        .disclose(&mask(vec![vec![]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
        .disclose(
            &mask(vec![vec![PathStep::index(LINES, 2), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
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
        .disclose(&mask(vec![vec![PathStep::index(CODES, 1)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
        .disclose(&mask(vec![vec![PathStep::index(LINES, 5)]]), &k.table)
        .unwrap();
    assert!(out.is_none(), "nothing selected is set: {out:?}");

    let with_other = arc
        .disclose(
            &mask(vec![vec![PathStep::index(LINES, 5), f(SKU)], vec![f(ID)]]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
    assert_eq!(field_numbers(with_other.root()), vec![ID]);
}

// (6)
#[test]
fn element_with_only_unset_selected_fields_is_omitted_and_list_truncated() {
    let k = kinds();
    let arc = order();

    // L2 has no note: nothing selected is set, so `lines` is omitted entirely.
    let none = arc
        .disclose(
            &mask(vec![vec![PathStep::index(LINES, 2), f(NOTE)], vec![f(ID)]]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
    assert_eq!(field_numbers(none.root()), vec![ID]);

    // With L0.sku also selected, the list ends at index 0.
    let truncated = arc
        .disclose(
            &mask(vec![
                vec![PathStep::index(LINES, 0), f(SKU)],
                vec![PathStep::index(LINES, 2), f(NOTE)],
            ]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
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
        .disclose(&mask(vec![vec![PathStep::key(TAGS, "k")]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
        .disclose(
            &mask(vec![vec![PathStep::key(NOTES, "a"), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
    let Some(FieldValue::Map(entries)) = notes.root().get_field(NOTES) else {
        panic!("expected notes map");
    };
    assert_eq!(entries.len(), 1);
    let a = elem(entries.get(&MapKey::from("a")).unwrap());
    assert_eq!(field_numbers(a), vec![SKU]);
    assert!(!contains(&output_bytes(&notes), b"NOTE-B-SKU"));

    // A missing key selects nothing.
    let missing = arc
        .disclose(&mask(vec![vec![PathStep::key(TAGS, "zzz")]]), &k.table)
        .unwrap();
    assert!(missing.is_none(), "{missing:?}");
}

// (8)
#[test]
fn selected_element_never_returns_neighbour_content() {
    let k = kinds();
    let arc = order();
    let out = arc
        .disclose(
            &mask(vec![vec![PathStep::index(LINES, 1), f(SKU)]]),
            &k.table,
        )
        .unwrap()
        .expect("something disclosed");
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
        let out = arc
            .disclose(m, &k.table)
            .unwrap()
            .expect("something disclosed");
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
        let err = cold.disclose(&m, &k.table).unwrap_err();
        assert!(matches!(err, ArcError::ColdNode(_)), "{m:?}: {err:?}");
    }
    // Hidden Cold values are simply absent.
    let ok = cold
        .disclose(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
            .disclose_hydrating(&m, &k.table, &store, &opts)
            .unwrap()
            .expect("something disclosed");
        assert_no_cold(&from_store);
        assert_eq!(
            Some(from_store),
            hot.disclose(&m, &k.table).unwrap(),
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
        .disclose_hydrating(
            &mask(vec![vec![PathStep::index(LINES, 1), f(SKU)]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap_err();
    assert_eq!(list_err, ArcError::MissingBlock(missing));

    let whole_list_err = arc
        .disclose_hydrating(&mask(vec![vec![f(LINES)]]), &k.table, &empty, &opts)
        .unwrap_err();
    assert_eq!(whole_list_err, ArcError::MissingBlock(missing));

    let map_err = arc
        .disclose_hydrating(
            &mask(vec![vec![PathStep::key(NOTES, "a")]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap_err();
    assert_eq!(map_err, ArcError::MissingBlock(missing));

    // The unselected Cold element is not loaded: selecting L0 alone succeeds.
    let ok = arc
        .disclose_hydrating(
            &mask(vec![vec![PathStep::index(LINES, 0), f(SKU)]]),
            &k.table,
            &empty,
            &opts,
        )
        .unwrap()
        .expect("something disclosed");
    assert_eq!(list(ok.root(), LINES).len(), 1);
}

// Refusals: values and masks that disagree with the field-kind table.

#[test]
fn masks_and_values_that_disagree_with_the_kinds_are_refused() {
    let k = kinds();
    let arc = order();

    let err = arc
        .disclose(&mask(vec![vec![f(77)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::FieldNotInKinds { field_number: 77 });

    let err = arc
        .disclose(&mask(vec![vec![PathStep::index(SHIPPING, 0)]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::SubscriptOnSingular {
            field_number: SHIPPING
        }
    );

    let err = arc
        .disclose(&mask(vec![vec![f(LINES), f(SKU)]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::NotRepeated {
            field_number: LINES
        }
    );

    let err = arc
        .disclose(&mask(vec![vec![PathStep::key(LINES, "x")]]), &k.table)
        .unwrap_err();
    assert_eq!(
        err,
        ArcError::NotRepeated {
            field_number: LINES
        }
    );

    let err = arc
        .disclose(&mask(vec![vec![PathStep::index(TAGS, 0)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::NotAMap { field_number: TAGS });

    let err = arc
        .disclose(&mask(vec![vec![f(ID), f(1)]]), &k.table)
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
        .disclose(&mask(vec![vec![f(AMOUNT)]]), &wrong)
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
        .disclose(&mask(vec![vec![f(CARD)], vec![f(IBAN)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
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
        .disclose(&mask(vec![vec![f(CARD)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert_eq!(field_numbers(card.root()), vec![CARD]);
    let id = both
        .disclose(&mask(vec![vec![f(ID)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert_eq!(field_numbers(id.root()), vec![ID]);

    // Both members selected, by path or by the whole-message mask: refused.
    let err = both
        .disclose(&mask(vec![vec![f(CARD)], vec![f(IBAN)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, conflict);
    let err = both.disclose(&mask(vec![vec![]]), &k.table).unwrap_err();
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
        let err = nested.disclose(&m, &table).unwrap_err();
        assert_eq!(err, nested_conflict, "{m:?}");
    }
    let one = nested
        .disclose(&mask(vec![vec![f(WRAP), f(A)]]), &table)
        .unwrap()
        .expect("something disclosed");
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
        let err = wrong_kind.disclose(&m, &k.table).unwrap_err();
        assert_eq!(
            err,
            ArcError::FieldKindMismatch { field_number: ZIP },
            "{m:?}"
        );
    }
    // Selecting only `address` does not reach `zip`.
    let ok = wrong_kind
        .disclose(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap()
        .expect("something disclosed");
    assert_eq!(field_numbers(child(ok.root(), SHIPPING)), vec![ADDRESS]);

    // A field the table does not declare, inside a message selected whole.
    let undeclared = bad_ship((40, FieldValue::string("x")));
    let err = undeclared
        .disclose(&mask(vec![vec![f(SHIPPING)]]), &k.table)
        .unwrap_err();
    assert_eq!(err, ArcError::FieldNotInKinds { field_number: 40 });
}

/// `None` stands for "nothing disclosed", so it is distinct from a selected message that is
/// present and empty.
#[test]
fn nothing_disclosed_is_none_and_distinct_from_an_empty_message() {
    let k = kinds();
    let arc = order();
    assert_eq!(arc.disclose(&FieldMask::default(), &k.table).unwrap(), None);

    // Selected fields that are all unset.
    let only_id = ProtoArc::new(
        RedactionMode::None,
        [(ID, FieldValue::string("ORD-3"))].into_iter().collect(),
        vec![],
    );
    let none = only_id
        .disclose(&mask(vec![vec![f(SHIPPING), f(ADDRESS)]]), &k.table)
        .unwrap();
    assert_eq!(none, None);

    // The whole-message mask on an empty root discloses that empty root.
    let empty = ProtoArc::new(RedactionMode::None, BTreeMap::new(), vec![]);
    let whole = empty
        .disclose(&mask(vec![vec![]]), &k.table)
        .unwrap()
        .expect("the whole-message mask selects the root");
    assert!(whole.root().fields().is_empty());
}
