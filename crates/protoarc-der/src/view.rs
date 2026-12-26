// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DER as a view of bytes in a tree.

use std::collections::BTreeMap;
use std::ops::Range;

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{Span, StarPath, Step};
use protoarc_tree::{FieldPath, PathStep, RedactionMode, Subscript};
use protoarc_view::{ByteRegion, Bytes, Part, Read, Traced, View};

use crate::{DerError, DerScheme, from_der};

/// Decodes all of `bytes` as [`from_der`] does. An error is one of the lowering; bytes that are not a
/// value of the schema are a refusal in the answer.
///
/// The paths are those of the node. Where a value is held in octets, the step into them is not one.
pub fn view(
    scheme: &DerScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &dyn Bytes,
) -> Result<Read<View>, DerError> {
    let traced = Traced::new(bytes);
    let read = |outcome, traced: Traced<'_>| {
        Ok(Read {
            outcome,
            read: traced.into_region(),
        })
    };
    let content = match traced.read(0..traced.len()) {
        Ok(content) => content.into_owned(),
        Err(refusal) => return read(Err(refusal), traced),
    };
    let decoded = match from_der(scheme, pool, desc, &content, RedactionMode::None) {
        Ok(decoded) => decoded,
        Err(DerError::Refused(refusal)) => {
            let why = format!("{} (path {})", refusal.why, refusal.path);
            return read(Err(protoarc_view::Refusal::new(refusal.at, why)), traced);
        }
        Err(error) => return Err(error),
    };
    let spans = &decoded.spans;
    let holds = |outer: &Span, inner: &Span| {
        let (outer, inner) = (&outer.path.0, &inner.path.0);
        inner.len() > outer.len() && inner.starts_with(outer)
    };
    let content_end = traced.len() * 8 + 1;
    let mut values = Vec::new();
    let mut parts = BTreeMap::new();
    for (at, span) in spans.iter().enumerate() {
        // Each span is followed by what is in it.
        if spans.get(at + 1).is_some_and(|next| holds(span, next)) || span.path.0.is_empty() {
            continue;
        }
        let content = content_of(span);
        if !spans.iter().any(|target| selects(span, target)) {
            values.push(content.clone());
        }
        let part = Part {
            carrier: bytes.carrier(content.clone()),
            read: way_to(spans, span, bytes).union(&bytes.read_region(content)),
        };
        parts.insert(path_in_node(&span.path), part);
    }
    let view = View {
        parts,
        shape: without(values, content_end, bytes),
        node: decoded.node.clone(),
        // One value has one encoding.
        rest: ByteRegion::new(),
    };
    read(Ok(view), traced)
}

fn content_of(span: &Span) -> Range<u64> {
    span.content.clone().unwrap_or(span.bits.clone())
}

/// All that a reader who goes straight to `target` looks at before its content: every tag and length
/// from the first byte on, without the contents that it can skip.
fn way_to(spans: &[Span], target: &Span, bytes: &dyn Bytes) -> ByteRegion {
    let before = |span: &&Span| span.bits.end <= target.bits.start && !selects(span, target);
    let skipped = spans.iter().filter(before).map(content_of).collect();
    without(skipped, content_of(target).start, bytes)
}

/// What decided the bits up to `end`, without those in `skipped`.
///
/// They are left out here, and not from a region of the tree: there, a bit can stand for its
/// neighbours too, as one character of Base64 does.
fn without(mut skipped: Vec<Range<u64>>, end: u64, bytes: &dyn Bytes) -> ByteRegion {
    skipped.sort_by_key(|range| (range.start, u64::MAX - range.end));
    let (mut out, mut at) = (ByteRegion::new(), 0);
    for range in skipped {
        if range.start > at {
            out.add_all(&bytes.read_region(at..range.start));
        }
        at = at.max(range.end);
    }
    out.add_all(&bytes.read_region(at..end.max(at)));
    out
}

/// Whether `span` can decide as what the octets around `target` are decoded: it stands beside them.
fn selects(span: &Span, target: &Span) -> bool {
    let steps = &target.path.0;
    let held = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| **step == Step::Decoded);
    held.into_iter().any(|(at, _)| {
        let message = &steps[..at - 1];
        span.path.0.len() == at && span.path.0.starts_with(message)
    })
}

fn path_in_node(path: &StarPath) -> FieldPath {
    let mut steps: Vec<PathStep> = Vec::new();
    for step in &path.0 {
        match *step {
            Step::Field(number) => steps.push(PathStep::field(number)),
            Step::Index(index) => {
                let list = steps.last_mut().expect("an index follows a field");
                list.subscript = Some(Subscript::Index(index as usize));
            }
            _ => {}
        }
    }
    FieldPath::new(steps)
}
