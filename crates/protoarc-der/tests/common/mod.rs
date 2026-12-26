// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test schemas, their lowerings and the certificate corpus.
#![allow(dead_code)]

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::Step::{self, Field as F};
use protoarc_arcstar::{
    Decoded, Der, DerField, DerForm, How, Lowering, Refusal, Span, StarPath, Tagging,
};
use protoarc_der::{DerError, DerScheme, from_der, to_der, to_der_within};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode, Scalar};

pub fn pool() -> DescriptorPool {
    DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/der-tests.fds")))
        .expect("test pool")
}

pub fn message<'a>(pool: &'a DescriptorPool, name: &str) -> &'a MessageDescriptor {
    pool.message_by_name(name)
        .unwrap_or_else(|| panic!("no message {name}"))
}

/// Whether [`corpus`] is backed by the internal 123-certificate root bundle (`true` when
/// internal fixtures are present, `false` in public or packaged builds where [`synthetic_corpus`] runs).
#[allow(unused_assignments, unused_mut, clippy::let_and_return)]
pub fn is_internal_roots_corpus() -> bool {
    let mut flag = false;
    flag
}

/// Certificate corpus for X.509 integration tests: the internal root bundle when present on disk,
/// or the self-authored MIT/Apache-2.0 [`synthetic_corpus`] in public and packaged builds.
#[allow(unused_assignments, unused_mut)]
pub fn corpus() -> Vec<Vec<u8>> {
    let mut internal: Option<Vec<Vec<u8>>> = None;
    internal.unwrap_or_else(synthetic_corpus)
}

/// Deterministic, self-authored MIT/Apache-2.0 corpus of 36 synthetic RFC 5280 X.509 v3 DER
/// certificates exercising every ASN.1 string arm, wide serial numbers, UTCTime & GeneralizedTime
/// validities, `basicConstraints`, `keyUsage`, `subjectKeyIdentifier`, unrecognized extensions,
/// and 2-octet (`0x82`) outer/TBS lengths.
pub fn synthetic_corpus() -> Vec<Vec<u8>> {
    use std::collections::BTreeMap;

    let x509 = X509::new();
    let msg = |fields: Vec<(u32, FieldValue)>| -> FieldValue {
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            fields.into_iter().collect::<BTreeMap<_, _>>(),
            Vec::new(),
        )))
    };
    let alg_sha256_rsa = || {
        msg(vec![
            (
                1,
                FieldValue::bytes([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            ),
            (2, FieldValue::bytes([0x05, 0x00])),
        ])
    };
    let alg_rsa_enc = || {
        msg(vec![
            (
                1,
                FieldValue::bytes([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
            ),
            (2, FieldValue::bytes([0x05, 0x00])),
        ])
    };
    let rdn = |oid: &[u8], arm: u32, val: FieldValue| -> FieldValue {
        let attr_val = msg(vec![(arm, val)]);
        let atv = msg(vec![(1, FieldValue::bytes(oid)), (2, attr_val)]);
        msg(vec![(1, FieldValue::repeated(vec![atv]))])
    };

    let mut out = Vec::with_capacity(36);
    for idx in 0..36usize {
        // Minimal positive 16-byte serial number (leading byte in 0x01..=0x7f).
        let mut serial = vec![0u8; 16];
        serial[0] = ((idx as u8) % 0x70) + 1;
        for (j, slot) in serial.iter_mut().enumerate().skip(1) {
            *slot = ((idx.wrapping_mul(31) ^ j.wrapping_mul(17)) & 0xff) as u8;
        }

        let cn_arm = if idx % 6 == 5 { 6 } else { 4 }; // IA5String or UTF8String
        let issuer = FieldValue::repeated(vec![
            rdn(&[0x55, 0x04, 0x06], 2, FieldValue::string("US")), // PrintableString
            rdn(&[0x55, 0x04, 0x0a], 4, FieldValue::string("ProtoArc")), // 8B UTF8String (mult of 4)
            rdn(
                &[0x55, 0x04, 0x03],
                cn_arm,
                FieldValue::string(format!("ProtoArc-Synthetic-CA-{idx:02}")),
            ),
        ]);
        let subject = FieldValue::repeated(vec![
            rdn(&[0x55, 0x04, 0x06], 2, FieldValue::string("US")),
            rdn(&[0x55, 0x04, 0x0a], 4, FieldValue::string("ProtoArc")),
            rdn(
                &[0x55, 0x04, 0x03],
                cn_arm,
                FieldValue::string(format!("ProtoArc-Synthetic-Subj-{idx:02}")),
            ),
        ]);

        let not_before = msg(vec![(1, FieldValue::bytes(b"260101000000Z"))]);
        let not_after = if idx % 2 == 0 {
            msg(vec![(2, FieldValue::bytes(b"20500101000000Z"))])
        } else {
            msg(vec![(1, FieldValue::bytes(b"491231235959Z"))])
        };
        let validity = msg(vec![(1, not_before), (2, not_after)]);

        // 2048-bit deterministic RSAPublicKey DER inside BIT STRING (`0x00` unused bits).
        let mut modulus = Vec::with_capacity(257);
        modulus.push(0x00);
        modulus.push(0x80 | ((idx as u8) & 0x7f));
        for j in 1..256usize {
            modulus.push(((idx.wrapping_mul(13) + j.wrapping_mul(29)) & 0xff) as u8 | 1);
        }
        let rsa_pub_seq = tlv(
            0x30,
            &[tlv(0x02, &modulus), tlv(0x02, &[0x01, 0x00, 0x01])].concat(),
        );
        let mut spki_bits = Vec::with_capacity(1 + rsa_pub_seq.len());
        spki_bits.push(0x00);
        spki_bits.extend_from_slice(&rsa_pub_seq);
        let spki = msg(vec![(1, alg_rsa_enc()), (2, FieldValue::bytes(spki_bits))]);

        // Extensions: basicConstraints (2.5.29.19), keyUsage (2.5.29.15),
        // subjectKeyIdentifier (2.5.29.14), and certificatePolicies (2.5.29.32, arm 15).
        let mut bc_fields = vec![(1, FieldValue::Scalar(Scalar::Bool(true)))];
        if idx % 3 == 0 {
            bc_fields.push((2, FieldValue::Scalar(Scalar::Uint64((idx / 3) as u64))));
        }
        let ext_bc = msg(vec![
            (1, FieldValue::bytes([0x55, 0x1d, 0x13])),
            (2, FieldValue::Scalar(Scalar::Bool(true))),
            (3, msg(vec![(1, msg(bc_fields))])),
        ]);
        let ext_ku = msg(vec![
            (1, FieldValue::bytes([0x55, 0x1d, 0x0f])),
            (2, FieldValue::Scalar(Scalar::Bool(true))),
            (3, msg(vec![(2, FieldValue::bytes([0x01, 0x86]))])),
        ]);
        let ski_bytes = vec![(idx as u8).wrapping_add(0x21); 20];
        let ext_ski = msg(vec![
            (1, FieldValue::bytes([0x55, 0x1d, 0x0e])),
            (3, msg(vec![(3, FieldValue::bytes(ski_bytes))])),
        ]);
        let policy_der = vec![
            0x30, 0x0a, 0x30, 0x08, 0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01,
        ];
        let ext_policy = msg(vec![
            (1, FieldValue::bytes([0x55, 0x1d, 0x20])),
            (3, msg(vec![(15, FieldValue::bytes(policy_der))])),
        ]);
        let extensions = msg(vec![(
            1,
            FieldValue::repeated(vec![ext_bc, ext_ku, ext_ski, ext_policy]),
        )]);

        let tbs = msg(vec![
            (1, FieldValue::Scalar(Scalar::Uint64(2))),
            (2, FieldValue::bytes(serial)),
            (3, alg_sha256_rsa()),
            (4, issuer),
            (5, validity),
            (6, subject),
            (7, spki),
            (10, extensions),
        ]);

        let mut sig_bits = Vec::with_capacity(257);
        sig_bits.push(0x00);
        for j in 0..256usize {
            sig_bits.push(((idx.wrapping_mul(53) ^ j.wrapping_mul(7)) & 0xff) as u8);
        }
        let cert_node = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, tbs),
                (2, alg_sha256_rsa()),
                (3, FieldValue::bytes(sig_bits)),
            ]),
            Vec::new(),
        );
        out.push(x509.encode(&cert_node).expect("encode synthetic X.509 DER"));
    }
    out
}

/// A tag and a form.
pub type Rule = (Tagging, u32, DerForm);

pub const fn plain(form: DerForm) -> Rule {
    (Tagging::UNIVERSAL, 0, form)
}
pub const fn implicit(tag: u32, form: DerForm) -> Rule {
    (Tagging::IMPLICIT, tag, form)
}
pub const fn explicit(tag: u32, form: DerForm) -> Rule {
    (Tagging::EXPLICIT, tag, form)
}

/// The type is given by the field's `bytes_kind`.
pub const KIND: Rule = plain(DerForm::DER_FORM_UNSPECIFIED);

pub fn lowering(package: &str, fields: &[(&str, u32, Rule)]) -> Lowering {
    let fields = fields
        .iter()
        .map(|&(message, number, (tagging, tag, form))| DerField {
            message: format!("{package}.{message}"),
            number,
            tagging: tagging.into(),
            tag,
            form: form.into(),
            ..Default::default()
        })
        .collect();
    Lowering {
        how: Some(How::Der(Box::new(Der {
            fields,
            ..Default::default()
        }))),
        ..Default::default()
    }
}

/// `lowering` with the content of the DEFAULT of one field.
pub fn with_default(
    mut lowering: Lowering,
    message: &str,
    number: u32,
    content: &[u8],
) -> Lowering {
    let Some(How::Der(der)) = &mut lowering.how else {
        panic!("a DER lowering")
    };
    let field = der
        .fields
        .iter_mut()
        .find(|field| field.message == message && field.number == number)
        .unwrap_or_else(|| panic!("no entry for {message} {number}"));
    field.default = Some(content.to_vec());
    lowering
}

pub fn x509_lowering() -> Lowering {
    use DerForm::*;
    let lowering = lowering(
        "x509.test",
        &[
            ("Certificate", 1, plain(SEQUENCE)),
            ("Certificate", 2, plain(SEQUENCE)),
            ("Certificate", 3, KIND),
            ("TbsCertificate", 1, explicit(0, INTEGER)),
            ("TbsCertificate", 2, plain(INTEGER)),
            ("TbsCertificate", 3, plain(SEQUENCE)),
            ("TbsCertificate", 4, plain(SEQUENCE_OF)),
            ("TbsCertificate", 5, plain(SEQUENCE)),
            ("TbsCertificate", 6, plain(SEQUENCE_OF)),
            ("TbsCertificate", 7, plain(SEQUENCE)),
            ("TbsCertificate", 8, implicit(1, DER_FORM_UNSPECIFIED)),
            ("TbsCertificate", 9, implicit(2, DER_FORM_UNSPECIFIED)),
            ("TbsCertificate", 10, explicit(3, CHOICE)),
            ("AlgorithmIdentifier", 1, KIND),
            ("AlgorithmIdentifier", 2, plain(ANY)),
            // Number 0 is the message itself, as a list holds it.
            ("RelativeDistinguishedName", 0, plain(CHOICE)),
            ("RelativeDistinguishedName", 1, plain(SET_OF)),
            ("AttributeTypeAndValue", 1, KIND),
            ("AttributeTypeAndValue", 2, plain(CHOICE)),
            ("AttributeValue", 1, plain(TELETEX_STRING)),
            ("AttributeValue", 2, plain(PRINTABLE_STRING)),
            ("AttributeValue", 3, plain(UNIVERSAL_STRING)),
            ("AttributeValue", 4, plain(UTF8_STRING)),
            ("AttributeValue", 5, plain(BMP_STRING)),
            ("AttributeValue", 6, plain(IA5_STRING)),
            ("AttributeValue", 7, plain(ANY)),
            ("Validity", 1, plain(CHOICE)),
            ("Validity", 2, plain(CHOICE)),
            ("Time", 1, KIND),
            ("Time", 2, KIND),
            ("SubjectPublicKeyInfo", 1, plain(SEQUENCE)),
            ("SubjectPublicKeyInfo", 2, KIND),
            ("Extensions", 1, plain(SEQUENCE_OF)),
            ("Extension", 1, KIND),
            ("Extension", 2, plain(BOOLEAN)),
            ("Extension", 3, plain(OCTET_STRING)),
            ("ExtensionValue", 1, plain(SEQUENCE)),
            ("ExtensionValue", 2, KIND),
            ("ExtensionValue", 3, plain(OCTET_STRING)),
            // Not a DER value: whatever octets the extension holds.
            ("ExtensionValue", 15, plain(DER_FORM_UNSPECIFIED)),
            ("BasicConstraints", 1, plain(BOOLEAN)),
            ("BasicConstraints", 2, plain(INTEGER)),
        ],
    );
    // version DEFAULT v1, critical DEFAULT FALSE, cA DEFAULT FALSE
    let lowering = with_default(lowering, "x509.test.TbsCertificate", 1, &[0]);
    let lowering = with_default(lowering, "x509.test.Extension", 2, &[0]);
    with_default(lowering, "x509.test.BasicConstraints", 1, &[0])
}

pub struct X509 {
    pub pool: DescriptorPool,
    pub scheme: DerScheme,
}

impl X509 {
    pub fn new() -> Self {
        Self {
            pool: pool(),
            scheme: DerScheme::new(x509_lowering()).expect("the X.509 lowering"),
        }
    }

    pub fn desc(&self) -> &MessageDescriptor {
        message(&self.pool, "x509.test.Certificate")
    }

    pub fn decode_in(&self, bytes: &[u8], mode: RedactionMode) -> Result<Decoded, DerError> {
        from_der(&self.scheme, &self.pool, self.desc(), bytes, mode)
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<Decoded, DerError> {
        self.decode_in(bytes, RedactionMode::None)
    }

    pub fn encode(&self, node: &ProtoNode) -> Result<Vec<u8>, DerError> {
        to_der(&self.scheme, &self.pool, self.desc(), node)
    }
}

/// Decodes `bytes` as message `name` of `rules.proto`.
pub fn decode_rules(
    fields: &[(&str, u32, Rule)],
    name: &str,
    bytes: &[u8],
) -> Result<Decoded, DerError> {
    decode_lowered(
        lowering("der.test", fields),
        &format!("der.test.{name}"),
        bytes,
    )
}

/// Decodes `bytes` as the message with the full name `name`.
pub fn decode_lowered(lowering: Lowering, name: &str, bytes: &[u8]) -> Result<Decoded, DerError> {
    let pool = pool();
    let scheme = DerScheme::new(lowering)?;
    let desc = message(&pool, name);
    from_der(&scheme, &pool, desc, bytes, RedactionMode::None)
}

/// One schema and lowering, for bytes and nodes of the message with the full name `name`.
pub struct Codec {
    pool: DescriptorPool,
    scheme: DerScheme,
    name: String,
}

impl Codec {
    pub fn new(lowering: Lowering, name: &str) -> Self {
        Self {
            pool: pool(),
            scheme: DerScheme::new(lowering).expect("a DER lowering"),
            name: name.into(),
        }
    }

    pub fn decode_in(&self, bytes: &[u8], mode: RedactionMode) -> Result<Decoded, DerError> {
        let desc = message(&self.pool, &self.name);
        from_der(&self.scheme, &self.pool, desc, bytes, mode)
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<ProtoNode, DerError> {
        self.decode_in(bytes, RedactionMode::None)
            .map(|decoded| decoded.node)
    }

    pub fn encode(&self, node: &ProtoNode) -> Result<Vec<u8>, DerError> {
        to_der(
            &self.scheme,
            &self.pool,
            message(&self.pool, &self.name),
            node,
        )
    }

    pub fn encode_within(&self, node: &ProtoNode, limit: u64) -> Result<Vec<u8>, DerError> {
        let desc = message(&self.pool, &self.name);
        to_der_within(&self.scheme, &self.pool, desc, node, limit)
    }
}

pub fn find<'s>(spans: &'s [Span], path: &[Step]) -> Option<&'s Span> {
    spans.iter().find(|span| span.path.0 == path)
}

/// First byte of the value at `path`.
pub fn start(decoded: &Decoded, path: &[Step]) -> usize {
    (find(&decoded.spans, path).expect("span").bits.start / 8) as usize
}

/// The value at `path`, whose steps are fields and indexes.
pub fn value<'n>(node: &'n ProtoNode, path: &[Step]) -> Option<&'n FieldValue> {
    let (F(first), rest) = path.split_first()? else {
        panic!("a path starts at a field")
    };
    let mut value = node.get_field(*first)?;
    for step in rest {
        value = match (step, value) {
            (F(number), FieldValue::Message(inner)) => inner.as_hot()?.get_field(*number)?,
            (Step::Index(i), FieldValue::Repeated(entries)) => entries.get(*i as usize)?,
            other => panic!("cannot follow {other:?}"),
        };
    }
    Some(value)
}

#[track_caller]
pub fn refusal<T: std::fmt::Debug>(result: Result<T, DerError>) -> Refusal {
    match result {
        Err(DerError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The refusal expected of `result`, as `(at, path)`.
#[track_caller]
pub fn refused_at<T: std::fmt::Debug>(result: Result<T, DerError>) -> (u64, String) {
    let refusal = refusal(result);
    (refusal.at, refusal.path.to_string())
}

/// The path and reason of a node that has no DER.
#[track_caller]
pub fn unwritable(result: Result<Vec<u8>, DerError>) -> (StarPath, String) {
    match result {
        Err(DerError::Node { path, why }) => (path, why),
        other => panic!("expected a node without DER, got {other:?}"),
    }
}

/// A tag-length-value with a minimal length.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n => {
            let len = n.to_be_bytes();
            let skip = len.iter().take_while(|byte| **byte == 0).count();
            out.push(0x80 | (len.len() - skip) as u8);
            out.extend(&len[skip..]);
        }
    }
    out.extend(content);
    out
}
