// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A certificate in Base64, in a header, in a request, in a tree, with one region through all of it.

mod common;

use common::{X509, corpus};
use protoarc_der::view;
use protoarc_rule::Sha256Alg;
use protoarc_tree::{
    FieldDiff, FieldEdit, FieldPath, FieldValue, PathStep, ProtoArc, RedactionMode, Subscript,
};
use protoarc_view::{ByteRegion, Bytes, Derived, InTree, Part, Piece, Read, View, base64, http};

const REQUEST: u32 = 1;

fn request_path() -> FieldPath {
    FieldPath::fields(&[REQUEST])
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes
        .chunks(3)
        .flat_map(|three| {
            let bits = three
                .iter()
                .chain([&0; 2])
                .take(3)
                .fold(0, |n, b| n << 8 | usize::from(*b));
            let character = move |i: usize| ALPHABET[bits >> (18 - 6 * i) & 63] as char;
            (0..4).map(move |i| if i <= three.len() { character(i) } else { '=' })
        })
        .collect()
}

fn tree(request: &[u8]) -> ProtoArc {
    let edit = FieldEdit::set(request_path(), FieldValue::bytes(request));
    ProtoArc::empty(RedactionMode::None)
        .fork(&FieldDiff::new(vec![edit]))
        .unwrap()
}

/// Where in a request the certificate is.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// In a header's value, in Base64. A delimiter ends it.
    Header,
    /// The body. The Content-Length header says where it ends.
    Body,
}

fn request(place: Place, certificate: &[u8]) -> Vec<u8> {
    let head = "POST / HTTP/1.1\r\nHost: shop\r\n";
    match place {
        Place::Header => {
            let certificate = encode_base64(certificate);
            format!("{head}Client-Cert: {certificate}\r\n\r\n").into_bytes()
        }
        Place::Body => {
            let head = format!("{head}Content-Length: {}\r\n\r\n", certificate.len());
            [head.as_bytes(), certificate].concat()
        }
    }
}

fn certificate(x509: &X509, place: Place, tree: &ProtoArc) -> Option<Read<View>> {
    let bytes = InTree::new(tree, &request_path()).unwrap().unwrap();
    let decode = |der: &Derived<'_>| view(&x509.scheme, &x509.pool, x509.desc(), der).unwrap();
    let head = http::request(&bytes).outcome.ok()?;
    if let Place::Body = place {
        return Some(decode(&http::body(&bytes).ok()?));
    }
    let value = head.parts.get(&http::header(1, http::VALUE))?;
    let mut carrier = value.carrier.iter();
    let (Some((_, bits)), None) = (carrier.next(), carrier.next()) else {
        return None;
    };
    let from = bits.start / 8..bits.end / 8;
    let text = bytes.read(from.clone()).unwrap().into_owned();
    let piece = Piece {
        bytes: 0..text.len() as u64,
        from,
        unit: (1, 1),
        because: value.read.clone(),
    };
    let text = Derived::new(&bytes, text, vec![piece], value.read.clone()).unwrap();
    Some(decode(&base64::decode(&text).ok()?))
}

/// The first part of the subject's first name.
fn subject() -> FieldPath {
    let entry = |field_number| PathStep {
        field_number,
        subscript: Some(Subscript::Index(0)),
        byte_range: None,
    };
    FieldPath::new(vec![
        PathStep::field(1),
        entry(6),
        entry(1),
        PathStep::field(2),
    ])
}

fn part_of(view: &View, path: &FieldPath) -> Part {
    let below = |other: &&FieldPath| other.steps().starts_with(path.steps());
    let path = view.parts.keys().find(below).expect("a name");
    view.parts[path].clone()
}

#[test]
fn a_name_in_a_certificate_in_a_request_has_a_region_in_the_tree() {
    let x509 = X509::new();
    let measured = [Place::Header, Place::Body].map(|place| {
        let (mut all, mut read, mut held) = (0, 0, 0);
        for der in corpus() {
            let request = request(place, &der);
            let tree = tree(&request);
            let view = certificate(&x509, place, &tree).unwrap().outcome.unwrap();
            // It is the certificate, with its root.
            let root = x509.decode(&der).unwrap().node.tree_hash();
            assert_eq!(view.node.tree_hash(), root);
            let part = part_of(&view, &subject());
            assert!(part.read.contains(&part.carrier));
            all += request.len() as u64;
            read += part.read.bits() / 8;
            held += part.carrier.bits() / 8;
        }
        println!("{place:?}, 123 names: {held} bytes hold them, {read} decide them, of {all}");
        (held, read, all)
    });
    let [(_, header, sent), (_, body, _)] = measured;
    assert!(body * 5 < header && header <= sent);
}

#[test]
fn a_change_outside_the_region_of_a_field_leaves_it() {
    let x509 = X509::new();
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut below = |most: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % most
    };
    let (mut kept, mut changed, mut shapes) = (0, 0, 0);
    let certificates = corpus().into_iter().step_by(7);
    for (der, place) in
        certificates.flat_map(|der| [Place::Header, Place::Body].map(|p| (der.clone(), p)))
    {
        let sent = request(place, &der);
        let before = certificate(&x509, place, &tree(&sent)).unwrap();
        let before = before.outcome.unwrap();
        let node = ProtoArc::from_node(before.node.clone().into());
        for _ in 0..150 {
            let mut other = sent.clone();
            let at = below(sent.len());
            other[at] = b"ABCZaz09+/\r :\x00\x01\x13"[below(16)];
            let Some(Read {
                outcome: Ok(after), ..
            }) = certificate(&x509, place, &tree(&other))
            else {
                continue;
            };
            let written = ByteRegion::of(&request_path(), at as u64 * 8..at as u64 * 8 + 8);
            let touched = before.touched(&written);
            if before.shape.is_disjoint(&written) {
                assert!(
                    before.parts.keys().eq(after.parts.keys()),
                    "{place:?} at {at}"
                );
                shapes += 1;
            }
            let after = ProtoArc::from_node(after.node.into());
            for path in before.parts.keys() {
                let same = node.get(path).unwrap() == after.get(path).unwrap();
                assert!(
                    same || touched.contains(path),
                    "{path:?}, {place:?} at {at}"
                );
                kept += usize::from(!touched.contains(path));
                changed += usize::from(!same);
            }
        }
    }
    assert!(
        kept > 10_000 && changed > 100 && shapes > 100,
        "{kept} {changed} {shapes}"
    );
}

#[test]
fn range_proofs_show_the_region() {
    use protoarc_arcstar::{ChunkLevels, verify_range};
    use protoarc_rule::ChunkTreeConfig;
    let x509 = X509::new();
    let der = corpus().into_iter().max_by_key(Vec::len).unwrap();
    let sent = request(Place::Body, &der);
    let tree = tree(&sent);
    let view = certificate(&x509, Place::Body, &tree).unwrap();
    let part = part_of(&view.outcome.unwrap(), &subject());
    let hash = Sha256Alg::new();
    let config = ChunkTreeConfig::new(0, 64, 4).unwrap();
    let levels = ChunkLevels::build(&hash, &sent, &config).unwrap();
    let mut shown = vec![None; sent.len()];
    for (_, bits) in part.read.iter() {
        let range = bits.start / 8..bits.end / 8;
        let proof = levels.prove(&hash, &sent, range).unwrap();
        let proven = verify_range(&hash, &config, &levels.root(), &proof).unwrap();
        for (at, byte) in (proven.at as usize..).zip(proven.bytes) {
            shown[at] = Some(byte);
        }
    }
    for (_, bits) in part.read.iter() {
        for at in (bits.start / 8) as usize..(bits.end / 8) as usize {
            assert_eq!(shown[at], Some(sent[at]));
        }
    }
    let opened = shown.iter().flatten().count();
    println!("{opened} bytes opened of {}", sent.len());
    assert!(opened < sent.len() / 2);
}

#[test]
fn what_an_extension_is_decoded_as_depends_on_its_identifier() {
    let x509 = X509::new();
    let der = corpus().remove(0);
    let read = |der: &[u8]| {
        let tree = tree(der);
        let bytes = InTree::new(&tree, &request_path()).unwrap().unwrap();
        let read = view(&x509.scheme, &x509.pool, x509.desc(), &bytes);
        read.unwrap().outcome.unwrap()
    };
    // basicConstraints, 2.5.29.19, and then an identifier that the schema has no case for.
    let identifier = [0x06, 0x03, 0x55, 0x1d, 0x13];
    let at = der.windows(5).position(|five| five == identifier).unwrap() + 4;
    let mut other = der.clone();
    other[at] = 0x63;
    let (before, after) = (read(&der), read(&other));
    let gone: Vec<_> = before
        .parts
        .keys()
        .filter(|path| !after.parts.contains_key(path))
        .collect();
    assert!(!gone.is_empty());
    let written = ByteRegion::of(&request_path(), at as u64 * 8..at as u64 * 8 + 8);
    let touched = before.touched(&written);
    assert!(gone.iter().all(|path| touched.contains(path)), "{gone:?}");
}
