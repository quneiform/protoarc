// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Percent-encoded values, and what decided them.

use std::ops::Range;

use protoarc_tree::{FieldDiff, FieldEdit, FieldPath, FieldValue, ProtoArc, RedactionMode};
use protoarc_view::{ByteRegion, Bytes, InTree, form};

fn at() -> FieldPath {
    FieldPath::fields(&[7])
}

fn tree(bytes: &[u8]) -> ProtoArc {
    let edit = FieldEdit::set(at(), FieldValue::bytes(bytes));
    let empty = ProtoArc::empty(RedactionMode::None);
    empty.fork(&FieldDiff::new(vec![edit])).unwrap()
}

type Value = Result<Vec<u8>, String>;

/// Every name and value in `text`, decoded, with the region each byte was read from and is held in.
#[allow(clippy::type_complexity)]
fn values(text: &[u8]) -> Vec<(Range<u64>, Value, Vec<(ByteRegion, ByteRegion)>)> {
    let tree = tree(text);
    let bytes = InTree::new(&tree, &at()).unwrap().unwrap();
    let mut out = Vec::new();
    for pair in form::pairs(&bytes, 0..bytes.len()).unwrap() {
        for part in [pair.name, pair.value] {
            let decoded = form::decode(&bytes, part.clone());
            let regions = decoded.as_ref().map_or(vec![], |value| {
                let bits = |at: u64| at * 8..at * 8 + 8;
                let both = |at| (value.read_region(bits(at)), value.carrier(bits(at)));
                (0..value.len()).map(both).collect()
            });
            let decoded = decoded.map_err(|refusal| refusal.to_string());
            out.push((
                part,
                decoded.map(|value| value.read(0..value.len()).unwrap().into_owned()),
                regions,
            ));
        }
    }
    out
}

#[test]
fn what_a_value_is() {
    let decoded = |text: &str| -> Vec<Value> {
        let values = values(text.as_bytes());
        values.into_iter().map(|(_, value, _)| value).collect()
    };
    let ok = |text: &str| Ok(text.as_bytes().to_vec());
    assert_eq!(
        decoded("id=1&text=a+b%2Bc"),
        [ok("id"), ok("1"), ok("text"), ok("a b+c")]
    );
    assert_eq!(
        decoded("a=b=c&d&="),
        [ok("a"), ok("b=c"), ok("d"), ok(""), ok(""), ok("")]
    );
    for broken in ["a=%", "a=%4", "a=%4&1", "a=%zz", "a=%+1"] {
        assert!(decoded(broken)[1].is_err(), "{broken}");
    }
}

/// The bytes that hold a byte decode to it, and a write that is not in what was read leaves it as it is.
#[test]
fn a_byte_is_what_its_region_says() {
    let mut random = 0x9E37_79B9_7F4A_7C15_u64;
    let mut below = |most: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 16) as usize % most
    };
    let (mut kept, mut moved) = (0, 0);
    for _ in 0..4_000 {
        let pieces = ["a", "%41", "+", "%2b", "1", "%25", "B"];
        let text: String = (0..1 + below(8))
            .map(|_| pieces[below(pieces.len())])
            .collect();
        let text = format!("x={text}");
        // In the value: the pair stays where it is.
        let place = 2 + below(text.len() - 2);
        let mut other = text.clone().into_bytes();
        other[place] = b"%4a+"[below(4)];
        let written = ByteRegion::of(&at(), place as u64 * 8..place as u64 * 8 + 8);

        let (_, value, regions) = values(text.as_bytes()).remove(1);
        let after = values(&other).remove(1).1;
        let value = value.unwrap();
        for (index, (read, held)) in regions.iter().enumerate() {
            assert!(read.contains(held));
            let (_, bits) = held.iter().next().unwrap();
            let held = &text.as_bytes()[bits.start as usize / 8..bits.end as usize / 8];
            let alone = values(&[b"x=", held].concat()).remove(1).1.unwrap();
            assert_eq!(alone, value[index..index + 1], "{text} at {index}");
            match (read.is_disjoint(&written), &after) {
                (true, Ok(after)) => {
                    kept += 1;
                    assert_eq!(after.get(index), Some(&value[index]), "{text} at {index}");
                }
                (false, Ok(after)) if after.get(index) != Some(&value[index]) => moved += 1,
                _ => {}
            }
        }
    }
    assert!(kept > 1_000 && moved > 1_000, "{kept} {moved}");
}
