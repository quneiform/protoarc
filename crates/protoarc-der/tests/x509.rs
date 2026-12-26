// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The X.509 answer keys: 123 system root certificates, checked against x509-parser.

mod common;

use std::ops::Range;

use common::{X509, corpus, find, is_internal_roots_corpus, synthetic_corpus, value};
use protoarc_arcstar::Decoded;
use protoarc_arcstar::Step::{self, Decoded as D, Field as F, Index as I};
use protoarc_tree::{FieldValue, Scalar};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::*;

/// The extension list: its field, then the entries of the message that makes it optional.
const EXTENSIONS: [Step; 3] = [F(1), F(10), F(1)];

fn parse(der: &[u8]) -> X509Certificate<'_> {
    let (rest, cert) = X509Certificate::from_der(der).expect("x509-parser reads it");
    assert!(rest.is_empty());
    cert
}

/// Where `inner`, a slice of `base`, is in it.
fn range(base: &[u8], inner: &[u8]) -> Range<usize> {
    let at = inner.as_ptr() as usize - base.as_ptr() as usize;
    assert!(at + inner.len() <= base.len());
    at..at + inner.len()
}

fn bytes(bits: &Range<u64>) -> Range<usize> {
    assert!(bits.start.is_multiple_of(8) && bits.end.is_multiple_of(8));
    (bits.start / 8) as usize..(bits.end / 8) as usize
}

/// Tag, length and content of the value at `path`.
#[track_caller]
fn whole(decoded: &Decoded, path: &[Step]) -> Range<usize> {
    bytes(&find(&decoded.spans, path).expect("span").bits)
}

#[track_caller]
fn content(decoded: &Decoded, path: &[Step]) -> Range<usize> {
    let span = find(&decoded.spans, path).expect("span");
    bytes(span.content.as_ref().expect("content"))
}

fn join(path: &[Step], rest: &[Step]) -> Vec<Step> {
    [path, rest].concat()
}

fn held_bytes<'d>(decoded: &'d Decoded, path: &[Step]) -> Option<&'d [u8]> {
    match value(&decoded.node, path)? {
        FieldValue::Bytes(bytes) => Some(bytes),
        other => panic!("{other:?} is not bytes"),
    }
}

#[test]
fn all_123_certificates_decode() {
    let x509 = X509::new();
    let certs = corpus();
    let (mut spans, mut size) = (0, 0);
    for (n, der) in certs.iter().enumerate() {
        let decoded = x509
            .decode(der)
            .unwrap_or_else(|e| panic!("certificate {n}: {e}"));
        spans += decoded.spans.len();
        size += der.len();
    }
    println!("{} certificates, {spans} spans, {size} bytes", certs.len());
    if is_internal_roots_corpus() {
        assert_eq!((certs.len(), spans, size), (123, 8_397, 137_103));
    } else {
        assert_eq!(certs.len(), 36);
        assert!(spans > 1_500 && size > 20_000);
    }
}

#[test]
fn spans_match_x509_parser() {
    let x509 = X509::new();
    let (mut checks, mut constraints, mut usages, mut key_ids) = (0, 0, 0, 0);
    for (n, der) in corpus().iter().enumerate() {
        let decoded = x509.decode(der).expect("decodes");
        let cert = parse(der);
        let tbs = &cert.tbs_certificate;

        let at = |path: &[Step]| whole(&decoded, path);
        assert_eq!(at(&[F(1)]), range(der, tbs.as_ref()), "{n} tbs");
        let serial = content(&decoded, &[F(1), F(2)]);
        assert_eq!(serial, range(der, tbs.raw_serial()), "{n} serial");
        let issuer = range(der, tbs.issuer.as_raw());
        assert_eq!(at(&[F(1), F(4)]), issuer, "{n} issuer");
        let subject = range(der, tbs.subject.as_raw());
        assert_eq!(at(&[F(1), F(6)]), subject, "{n} subject");
        let key = range(der, tbs.subject_pki.raw);
        assert_eq!(at(&[F(1), F(7)]), key, "{n} spki");
        checks += 5;

        for (i, extension) in tbs.extensions().iter().enumerate() {
            let entry = join(&EXTENSIONS, &[I(i as u32)]);
            let id = content(&decoded, &join(&entry, &[F(1)]));
            assert_eq!(&der[id], extension.oid.as_bytes(), "{n} extension {i} id");
            let octets = content(&decoded, &join(&entry, &[F(3)]));
            let expected = range(der, extension.value);
            assert_eq!(octets, expected, "{n} extension {i} value");
            checks += 2;

            let inside = join(&entry, &[F(3), D]);
            let in_tree = join(&entry, &[F(3)]);
            match extension.parsed_extension() {
                ParsedExtension::BasicConstraints(expected) => {
                    let arm = join(&inside, &[F(1)]);
                    assert_eq!(whole(&decoded, &arm), octets, "{n} basicConstraints");
                    let ca = value(&decoded.node, &join(&in_tree, &[F(1), F(1)]));
                    let expected_ca = expected
                        .ca
                        .then_some(FieldValue::Scalar(Scalar::Bool(true)));
                    assert_eq!(ca, expected_ca.as_ref(), "{n} cA");
                    let path_len = value(&decoded.node, &join(&in_tree, &[F(1), F(2)]));
                    let expected_len = expected
                        .path_len_constraint
                        .map(|len| FieldValue::Scalar(Scalar::Uint64(len.into())));
                    assert_eq!(path_len, expected_len.as_ref(), "{n} pathLen");
                    checks += 3;
                    constraints += 1;
                }
                ParsedExtension::KeyUsage(expected) => {
                    let arm = join(&inside, &[F(2)]);
                    assert_eq!(whole(&decoded, &arm), octets, "{n} keyUsage");
                    // One octet with the count of unused bits, then the flags from the high bit.
                    let bits = held_bytes(&decoded, &join(&in_tree, &[F(2)])).expect("keyUsage");
                    let signs = expected.digital_signature();
                    assert_eq!(bits[1] & 0x80 != 0, signs, "{n} digitalSignature");
                    let certifies = expected.key_cert_sign();
                    assert_eq!(bits[1] & 0x04 != 0, certifies, "{n} keyCertSign");
                    checks += 3;
                    usages += 1;
                }
                ParsedExtension::SubjectKeyIdentifier(expected) => {
                    let id = held_bytes(&decoded, &join(&in_tree, &[F(3)])).expect("key id");
                    assert_eq!(id, expected.0, "{n} subjectKeyIdentifier");
                    let arm = content(&decoded, &join(&inside, &[F(3)]));
                    assert_eq!(&der[arm], expected.0, "{n} subjectKeyIdentifier span");
                    checks += 1;
                    key_ids += 1;
                }
                _ => {
                    // No value of its own inside the octets, so no span.
                    let inner = |s: &&protoarc_arcstar::Span| s.path.0.starts_with(&inside);
                    assert!(decoded.spans.iter().find(inner).is_none(), "{n} {i}");
                }
            }
        }
    }
    println!(
        "{checks} checks; {constraints} basicConstraints, {usages} keyUsage, {key_ids} key ids"
    );
    if is_internal_roots_corpus() {
        assert_eq!(checks, 2_343);
        assert_eq!((constraints, usages, key_ids), (123, 118, 121));
    } else {
        assert_eq!((constraints, usages, key_ids), (36, 36, 36));
        assert!(checks >= 36 * 15);
    }
}

#[test]
fn wide_serials_are_kept_exactly() {
    let x509 = X509::new();
    for (n, der) in corpus().iter().enumerate() {
        let decoded = x509.decode(der).expect("decodes");
        let serial = held_bytes(&decoded, &[F(1), F(2)]);
        assert_eq!(serial, Some(parse(der).tbs_certificate.raw_serial()), "{n}");
    }
}

#[test]
fn name_attributes_agree_with_x509_parser() {
    let x509 = X509::new();
    // By arm: TeletexString, PrintableString, UniversalString, UTF8String, BMPString, IA5String, other.
    let mut seen = [0; 7];
    for (n, der) in corpus().iter().enumerate() {
        let decoded = x509.decode(der).expect("decodes");
        let cert = parse(der);
        for (field, name) in [(4, cert.issuer()), (6, cert.subject())] {
            for (i, names) in name.iter_rdn().enumerate() {
                for (j, attribute) in names.iter().enumerate() {
                    let place = [F(1), F(field), I(i as u32), F(1), I(j as u32)];
                    let expected = attribute.attr_value();
                    let arm = match expected.tag().0 {
                        20 => 1,
                        19 => 2,
                        28 => 3,
                        12 => 4,
                        30 => 5,
                        22 => 6,
                        _ => 7,
                    };
                    let value = value(&decoded.node, &join(&place, &[F(2), F(arm)]));
                    let expected = match arm {
                        2 | 4 | 6 => FieldValue::string(attribute.as_str().expect("text")),
                        7 => panic!("certificate {n}: tag {}", expected.tag()),
                        _ => FieldValue::bytes(expected.data),
                    };
                    assert_eq!(value, Some(&expected), "certificate {n}, {field}[{i}]");
                    let kind = held_bytes(&decoded, &join(&place, &[F(1)]));
                    assert_eq!(kind, Some(attribute.attr_type().as_bytes()));
                    seen[arm as usize - 1] += 1;
                }
            }
        }
    }
    println!("name attributes by arm: {seen:?}");
    assert!(seen[1] > 0 && seen[3] > 0);
}

#[test]
fn a_universal_string_name_decodes() {
    // The first name attribute with a length a UniversalString can have, retagged.
    let x509 = X509::new();
    let mut found = 0;
    for mut der in corpus() {
        let decoded = x509.decode(&der).expect("decodes");
        let names = [F(1), F(6)];
        let attribute = decoded.spans.iter().find(|span| {
            let whole = bytes(&span.bits);
            span.path.0.starts_with(&names)
                && matches!(span.path.0[..], [.., F(2), F(_)])
                && (whole.len() - 2).is_multiple_of(4)
                && matches!(der[whole.start], 0x0c | 0x13)
        });
        let Some(attribute) = attribute else { continue };
        let at = bytes(&attribute.bits);
        der[at.start] = 0x1c;
        let again = x509.decode(&der).expect("UniversalString");
        let value = &attribute.path.0[..attribute.path.0.len() - 1];
        let kept = held_bytes(&again, &join(value, &[F(3)]));
        assert_eq!(kept, Some(&der[at.start + 2..at.end]));
        let cert = parse(&der);
        let seen = cert.subject().iter_attributes().any(|attribute| {
            attribute.attr_value().tag().0 == 28
                && attribute.attr_value().data == &der[at.start + 2..at.end]
        });
        assert!(seen, "x509-parser sees it too");
        found += 1;
        break;
    }
    assert_eq!(found, 1);
}

#[test]
fn unrecognized_extension_is_uninterpreted_bytes() {
    let x509 = X509::new();
    let mut seen = 0;
    for (n, der) in corpus().iter().enumerate() {
        let decoded = x509.decode(der).expect("decodes");
        for (i, extension) in parse(der).extensions().iter().enumerate() {
            if let [0x55, 0x1d, 0x13 | 0x0f | 0x0e] = extension.oid.as_bytes() {
                continue;
            }
            let arm = join(&EXTENSIONS, &[I(i as u32), F(3), F(15)]);
            let kept = held_bytes(&decoded, &arm);
            assert_eq!(kept, Some(extension.value), "{n} extension {i}");
            seen += 1;
        }
    }
    println!("{seen} extensions outside the three cases");
    assert!(seen > 0);
}

#[test]
fn synthetic_public_corpus_matches_x509_parser_and_reencodes_identically() {
    let x509 = X509::new();
    let certs = synthetic_corpus();
    assert_eq!(certs.len(), 36);
    for (n, der) in certs.iter().enumerate() {
        let cert = parse(der);
        let decoded = x509
            .decode(der)
            .unwrap_or_else(|e| panic!("synthetic cert {n}: {e}"));
        let reencoded = x509
            .encode(&decoded.node)
            .expect("re-encode synthetic cert");
        assert_eq!(
            &reencoded, der,
            "synthetic cert {n} byte-exact DER roundtrip"
        );
        assert_eq!(
            whole(&decoded, &[F(1)]),
            range(der, cert.tbs_certificate.as_ref()),
            "synthetic cert {n} tbs span"
        );
    }
}
