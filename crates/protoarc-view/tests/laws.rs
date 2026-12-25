// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a read region promises, over generated requests and generated changes to them.

use std::ops::Range;

use protoarc_tree::{
    FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, PathStep, ProtoArc, RedactionMode,
    Subscript,
};
use protoarc_view::{
    ByteRegion, Bytes, InTree, Pages, PutError, Read, Refusal, Traced, View, form, http, put,
};

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, most: usize) -> usize {
        (self.next() >> 16) as usize % most
    }

    fn pick<'a, T: ?Sized>(&mut self, of: &[&'a T]) -> &'a T {
        of[self.below(of.len())]
    }
}

const AT: u32 = 7;

fn at() -> FieldPath {
    FieldPath::fields(&[AT])
}

fn tree(bytes: &[u8]) -> ProtoArc {
    let edit = FieldEdit::set(at(), FieldValue::bytes(bytes));
    let empty = ProtoArc::empty(RedactionMode::None);
    empty.fork(&FieldDiff::new(vec![edit])).unwrap()
}

fn read(bytes: &[u8]) -> Read<View> {
    let tree = tree(bytes);
    http::request(&InTree::new(&tree, &at()).unwrap().unwrap())
}

fn request(random: &mut Random) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(random.pick(&["GET", "POST", "PUT"]).as_bytes());
    out.extend(
        random
            .pick(&[" / ", " /a?b=c ", " /doc/7?x=%20 "])
            .as_bytes(),
    );
    out.extend(b"HTTP/1.1\r\nHost: shop\r\n");
    for _ in 0..random.below(4) {
        out.extend(
            random
                .pick(&["X-Scope", "Accept", "Cookie", "x"])
                .as_bytes(),
        );
        out.extend(random.pick(&[": ", ":", ":  "]).as_bytes());
        out.extend(random.pick(&["review", "*/*", "a=b; c=d", ""]).as_bytes());
        out.extend(random.pick(&["\r\n", " \r\n"]).as_bytes());
    }
    let body = &b"name=Ada&note=hello+world"[..random.below(26)];
    match random.below(3) {
        0 => out.extend(b"\r\n"),
        1 => {
            out.extend(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend(body);
        }
        _ => {
            out.extend(b"Transfer-Encoding: chunked\r\n\r\n");
            for chunk in body.chunks(1 + random.below(9)) {
                out.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend(chunk);
                out.extend(b"\r\n");
            }
            out.extend(b"0\r\n\r\n");
        }
    }
    out
}

/// Another byte string, and the region that was written to get it.
fn changed(random: &mut Random, bytes: &[u8]) -> (Vec<u8>, ByteRegion) {
    let mut out = bytes.to_vec();
    let place = random.below(bytes.len());
    let new = random.pick(&["\r", "\n", ":", " ", "0", "9", "a", "Z", "\x01", "\r\n"]);
    let bits: Range<u64> = match random.below(4) {
        0 => {
            out.remove(place);
            place as u64 * 8..u64::MAX
        }
        1 => {
            out.splice(place..place, new.bytes());
            place as u64 * 8..u64::MAX
        }
        2 => {
            out.extend(new.bytes());
            bytes.len() as u64 * 8..u64::MAX
        }
        _ => {
            out[place] = new.as_bytes()[0];
            place as u64 * 8..place as u64 * 8 + 8
        }
    };
    (out, ByteRegion::of(&at(), bits))
}

fn same(a: &Result<View, Refusal>, b: &Result<View, Refusal>) -> bool {
    match (a, b) {
        (Ok(a), Ok(b)) => root(a) == root(b),
        (Err(a), Err(b)) => a == b,
        _ => false,
    }
}

fn root(view: &View) -> protoarc_tree::TreeHash {
    view.node.tree_hash()
}

#[test]
fn what_was_not_read_does_not_change_the_answer() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let (mut kept_fields, mut kept_refusals, mut kept_shapes, mut accepted) = (0, 0, 0, 0);
    for _ in 0..40_000 {
        let mut bytes = request(&mut random);
        // Half start from bytes that are broken already.
        if random.below(2) == 0 {
            bytes = changed(&mut random, &bytes).0;
        }
        let before = read(&bytes);
        let (after, written) = changed(&mut random, &bytes);
        let after = read(&after);
        if before.read.is_disjoint(&written) {
            assert!(
                same(&before.outcome, &after.outcome),
                "{bytes:?} {written:?}"
            );
            kept_refusals += 1;
        }
        let (Ok(before), Ok(after)) = (before.outcome, after.outcome) else {
            continue;
        };
        accepted += 1;
        let touched = before.touched(&written);
        if before.shape.is_disjoint(&written) {
            assert!(before.parts.keys().eq(after.parts.keys()));
            kept_shapes += 1;
        }
        let after = ProtoArc::from_node(after.node.into());
        let node = ProtoArc::from_node(before.node.clone().into());
        for path in before.parts.keys().filter(|path| !touched.contains(path)) {
            assert_eq!(
                node.get(path).unwrap(),
                after.get(path).unwrap(),
                "{path:?}"
            );
            kept_fields += 1;
        }
    }
    // The laws were put to the test, and not only stated.
    assert!(
        kept_refusals > 1_000 && kept_shapes > 300 && accepted > 1_000 && kept_fields > 1_000,
        "{kept_refusals} {kept_shapes} {accepted} {kept_fields}"
    );
}

#[test]
fn a_carrier_holds_the_value() {
    let mut random = Random(7);
    for _ in 0..5_000 {
        let bytes = request(&mut random);
        let view = read(&bytes).outcome.unwrap();
        let node = ProtoArc::from_node(view.node.clone().into());
        for (path, part) in &view.parts {
            let held: Vec<u8> = part
                .carrier
                .iter()
                .flat_map(|(_, bits)| &bytes[(bits.start / 8) as usize..(bits.end / 8) as usize])
                .copied()
                .collect();
            let value = match node.get(path).unwrap() {
                Some(FieldValue::Bytes(value)) => value.to_vec(),
                Some(FieldValue::String(value)) => value.as_bytes().to_vec(),
                None => Vec::new(),
                other => panic!("{other:?}"),
            };
            assert_eq!(held, value, "{path:?} of {bytes:?}");
            assert!(part.read.contains(&part.carrier));
        }
    }
}

/// The one way to write a view that has no rest.
fn encode(view: &View) -> Vec<u8> {
    let node = ProtoArc::from_node(view.node.clone().into());
    let get = |path: &FieldPath| match node.get(path).unwrap() {
        Some(FieldValue::Bytes(value)) => value.to_vec(),
        Some(FieldValue::String(value)) => value.as_bytes().to_vec(),
        _ => Vec::new(),
    };
    let field = |number| get(&FieldPath::fields(&[number]));
    let mut out = [
        &field(http::METHOD)[..],
        b" ",
        &field(http::TARGET),
        b" HTTP/1.1\r\n",
    ]
    .concat();
    let headers = view
        .parts
        .keys()
        .filter(|path| path.steps().len() == 2)
        .count()
        / 2;
    for index in 0..headers {
        out.extend(get(&http::header(index, http::NAME)));
        out.extend(b":");
        out.extend(get(&http::header(index, http::VALUE)));
        out.extend(b"\r\n");
    }
    out.extend(b"\r\n");
    out.extend(field(http::BODY));
    out
}

#[test]
fn a_view_without_a_rest_gives_the_bytes_back() {
    let mut random = Random(11);
    let mut whole = 0;
    for _ in 0..5_000 {
        let bytes = request(&mut random);
        let bytes: Vec<u8> = match random.below(2) {
            0 => bytes,
            _ => String::from_utf8(bytes)
                .unwrap()
                .replace(": ", ":")
                .replace(": ", ":")
                .replace(" \r", "\r")
                .into(),
        };
        let view = read(&bytes).outcome.unwrap();
        assert_eq!(view.rest.is_empty(), encode(&view) == bytes, "{bytes:?}");
        whole += usize::from(view.rest.is_empty());
    }
    assert!(whole > 500, "{whole}");
}

#[test]
fn requests_that_programs_disagree_about_are_refused() {
    let refused = |head: &str, why: &str| {
        let refusal = read(head.as_bytes()).outcome.unwrap_err();
        assert!(refusal.why.contains(why), "{head:?}: {refusal}");
    };
    let host = "POST / HTTP/1.1\r\nHost: a\r\n";
    refused(
        &format!("{host}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        "second statement",
    );
    refused(
        &format!("{host}Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"),
        "second statement",
    );
    refused(
        &format!("{host}Content-Length: 1\r\nContent-Length: 1\r\n\r\na"),
        "second statement",
    );
    refused(
        &format!("{host}Content-Length: +1\r\n\r\na"),
        "not a length",
    );
    refused(
        &format!("{host}Content-Length: 01\r\n\r\na"),
        "not a length",
    );
    refused(
        &format!("{host}Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"),
        "transfer coding",
    );
    refused(
        &format!("{host}Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n"),
        "not \":\"",
    );
    refused(&format!("{host}X: a\r\n b\r\n\r\n"), r#"not "\r\n""#);
    refused(&format!("{host}X: a\nY: b\r\n\r\n"), r#"not "\r\n""#);
    refused(
        &format!("{host}Transfer-Encoding: chunked\r\n\r\n1;x\r\na\r\n0\r\n\r\n"),
        r#"not "\r\n""#,
    );
    refused(
        &format!("{host}Transfer-Encoding: chunked\r\n\r\n0\r\nX: a\r\n\r\n"),
        r#"not "\r\n""#,
    );
    refused(
        &format!("{host}\r\nGET /admin HTTP/1.1\r\n"),
        "bytes after the end",
    );
    refused(&format!("{host}Host: b\r\n\r\n"), "2 Host headers");
    refused("GET / HTTP/1.1\r\n\r\n", "0 Host headers");
    refused(
        &format!("{host}Content-Length: 5\r\n\r\nabc"),
        "shorter than",
    );
}

#[test]
fn putting_a_value_changes_that_field_only_or_is_refused() {
    let sent = b"POST /a HTTP/1.1\r\nHost: shop\r\nCookie: a=b\r\nContent-Length: 3\r\n\r\nabc";
    let tree = tree(sent);
    let decode = |bytes: &InTree<'_>| http::request(bytes);
    let write = |field: &FieldPath, new: &str| put(&tree, &at(), decode, field, new.as_bytes());
    let cookie = http::header(1, http::VALUE);
    let out = write(&cookie, "redacted by the proxy").unwrap();
    let bytes = InTree::new(&out, &at()).unwrap().unwrap();
    let text = String::from_utf8(bytes.read(0..bytes.len()).unwrap().into()).unwrap();
    assert_eq!(
        text,
        "POST /a HTTP/1.1\r\nHost: shop\r\nCookie: redacted by the proxy\r\nContent-Length: 3\r\n\r\nabc"
    );
    // It would be another header.
    assert!(matches!(
        write(&cookie, "a\r\nX-Admin: 1"),
        Err(PutError::ChangesMore)
    ));
    assert!(matches!(
        write(&cookie, "a\r\n\r\nxyz"),
        Err(PutError::After(_) | PutError::ChangesMore)
    ));
    // The stated length would be wrong.
    assert!(matches!(
        write(&FieldPath::fields(&[http::BODY]), "abcd"),
        Err(PutError::After(_))
    ));
    write(&FieldPath::fields(&[http::BODY]), "xyz").unwrap();
    // It decides how the rest is read.
    assert!(matches!(
        write(&http::header(2, http::VALUE), "2"),
        Err(PutError::After(_))
    ));
}

#[test]
fn pages_are_one_run_of_bytes_with_a_region_in_each() {
    let page = |number| {
        FieldPath::new(vec![PathStep {
            field_number: 3,
            subscript: Some(Subscript::Key(MapKey::Uint(number))),
            byte_range: None,
        }])
    };
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(MapKey::Uint(1), FieldValue::bytes([1; 16]));
    entries.insert(MapKey::Uint(3), FieldValue::bytes([3; 16]));
    let edit = FieldEdit::set(FieldPath::fields(&[3]), FieldValue::map(entries));
    let empty = ProtoArc::empty(RedactionMode::None);
    let tree = empty.fork(&FieldDiff::new(vec![edit])).unwrap();
    let pages = Pages::new(&tree, 3, 16, 64);
    assert_eq!(
        pages.read(30..50).unwrap()[..],
        [&[1; 2][..], &[0; 16], &[3; 2]].concat()
    );
    let mut region = ByteRegion::of(&page(1), 14 * 8..128);
    region.add(&page(2), 0..128);
    region.add(&page(3), 0..16);
    assert_eq!(pages.carrier(30 * 8..50 * 8), region);
    assert_eq!(pages.read(60..65).unwrap_err().at, 60);
    let values = region.values();
    assert!(values.contains(&page(2)) && !values.contains(&page(0)));
}

#[test]
fn regions_are_sets_of_bits() {
    let mut random = Random(5);
    let paths = [FieldPath::fields(&[1]), FieldPath::fields(&[2])];
    let model = |region: &ByteRegion| -> Vec<bool> {
        let mut out = vec![false; 128];
        for (path, bits) in region.iter() {
            let first = if *path == paths[0] { 0 } else { 64 };
            for bit in bits {
                assert!(!std::mem::replace(&mut out[first + bit as usize], true));
            }
        }
        out
    };
    let mut region = || {
        let mut out = ByteRegion::new();
        for _ in 0..random.below(7) {
            let start = random.below(60) as u64;
            out.add(
                &paths[random.below(2)],
                start..start + random.below(5) as u64,
            );
        }
        out
    };
    for _ in 0..20_000 {
        let (a, b) = (region(), region());
        let both = |op: fn(bool, bool) -> bool| -> Vec<bool> {
            model(&a)
                .into_iter()
                .zip(model(&b))
                .map(|(a, b)| op(a, b))
                .collect()
        };
        assert_eq!(model(&a.union(&b)), both(|a, b| a | b));
        assert_eq!(model(&a.intersect(&b)), both(|a, b| a & b));
        assert_eq!(model(&a.difference(&b)), both(|a, b| a & !b));
        assert_eq!(a.is_disjoint(&b), both(|a, b| a & b).iter().all(|bit| !bit));
        assert_eq!(a.contains(&b), both(|a, b| b & !a).iter().all(|bit| !bit));
        assert_eq!(a.union(&b), b.union(&a));
    }
}

fn in_chunks(content: &[u8], size: usize) -> Vec<u8> {
    let mut out = b"POST / HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for chunk in content.chunks(size) {
        out.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend(chunk);
        out.extend(b"\r\n");
    }
    out.extend(b"0\r\n\r\n");
    out
}

/// A request in the body of another one, which came in chunks.
fn read_inner(bytes: &[u8]) -> Option<View> {
    let tree = tree(bytes);
    let outer = InTree::new(&tree, &at()).unwrap().unwrap();
    http::request(&outer).outcome.ok()?;
    let body = http::body(&outer).ok()?;
    http::request(&body).outcome.ok()
}

fn assert_the_rest_is_as_it_was(before: &View, after: &View, written: &ByteRegion) {
    let there = before.parts.keys().eq(after.parts.keys());
    assert!(there || !before.shape.is_disjoint(written));
    let trees = [before, after].map(|view| ProtoArc::from_node(view.node.clone().into()));
    for (path, part) in &before.parts {
        if part.read.is_disjoint(written) {
            let [was, is] = trees.each_ref().map(|tree| tree.get(path).unwrap());
            assert_eq!(was, is, "{path:?}");
        }
    }
}

/// The size of an outer chunk decides which bytes an inner body has, and is not in its carrier.
#[test]
fn a_body_inside_another_was_decided_by_both() {
    let head = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\n\r\n";
    let outer = |size: char| {
        let start = "POST / HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: chunked\r\n\r\n";
        let rest = "\r\nabc\r\n9\r\nxy\r\n2\r\nzw\r\n0\r\n\r\n";
        format!("{start}{:x}\r\n{head}\r\n{size}{rest}", head.len())
    };
    let (one, other) = (outer('3'), outer('a'));
    let place = one.bytes().zip(other.bytes()).position(|(a, b)| a != b);
    let place = place.unwrap() as u64;
    let written = ByteRegion::of(&at(), place * 8..place * 8 + 8);
    let views = [one, other].map(|sent| read_inner(sent.as_bytes()).unwrap());
    let body = FieldPath::fields(&[http::BODY]);
    let [was, is] = views.each_ref().map(|view| view.node.get_field(http::BODY));
    assert_ne!(was, is);
    assert!(!views[0].parts[&body].read.is_disjoint(&written));
}

#[test]
fn what_was_not_read_does_not_change_an_inner_request() {
    let mut random = Random(0x5EED);
    let mut both = 0;
    for _ in 0..20_000 {
        let content = request(&mut random);
        let sent = in_chunks(&content, 1 + random.below(40));
        let (other, written) = changed(&mut random, &sent);
        if let (Some(before), Some(after)) = (read_inner(&sent), read_inner(&other)) {
            both += 1;
            assert_the_rest_is_as_it_was(&before, &after, &written);
        }
    }
    assert!(both > 1_000, "{both}");
}

/// It grew with the cube of the number of chunks once, and 800 of them took seconds.
#[test]
fn many_small_chunks_are_read() {
    let sent = in_chunks(&[b'a'; 4_000], 1);
    let tree = tree(&sent);
    let bytes = InTree::new(&tree, &at()).unwrap().unwrap();
    let body = http::body(&bytes).unwrap();
    let value = form::decode(&body, 0..body.len()).unwrap();
    assert_eq!(value.len(), 4_000);
    assert!(http::request(&bytes).outcome.is_ok());
}

/// A page of another length is refused, so where it ends was read too.
#[test]
fn a_page_that_is_cut_short_was_read() {
    let page = |number| {
        let subscript = Some(Subscript::Key(MapKey::Uint(number)));
        FieldPath::new(vec![PathStep {
            field_number: 3,
            subscript,
            byte_range: None,
        }])
    };
    let with = |len: usize| {
        let pages = [(0, 16), (1, len)]
            .map(|(number, len)| FieldEdit::set(page(number), FieldValue::bytes(vec![1; len])));
        let empty = ProtoArc::empty(RedactionMode::None);
        empty.fork(&FieldDiff::new(pages.to_vec())).unwrap()
    };
    let written = ByteRegion::of(&page(1), 64..u64::MAX);
    let mut answers = Vec::new();
    for tree in [with(16), with(8)] {
        let pages = Pages::new(&tree, 3, 16, 64);
        let traced = Traced::new(&pages);
        answers.push(traced.read(16..18).is_ok());
        assert!(!traced.into_region().is_disjoint(&written));
    }
    assert_eq!(answers, [true, false]);
}
