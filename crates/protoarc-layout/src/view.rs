// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C structure layouts as a [`protoarc_view::View`] over [`protoarc_view::Bytes`] (such as
//! `InTree`, `Pages` over `Radix16V1` guest RAM, or `Derived` bytes).

use std::borrow::Cow;
use std::collections::BTreeMap;

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{ByteSource, Refusal as StarRefusal, Span, StarPath, Step};
use protoarc_tree::{FieldPath, PathStep, RedactionMode};
use protoarc_view::{ByteRegion, Bytes, Part, Read, Refusal as ViewRefusal, Traced, View};

use crate::{LayoutError, LayoutScheme, from_layout};

struct BytesAsSource<'a>(&'a dyn Bytes);

impl ByteSource for BytesAsSource<'_> {
    fn read(&self, at: u64, len: usize) -> Result<Cow<'_, [u8]>, StarRefusal> {
        let end = at.checked_add(len as u64).ok_or_else(|| StarRefusal {
            at,
            path: StarPath::default(),
            why: format!("read range overflow at {at} + {len}"),
        })?;
        self.0.read(at..end).map_err(|r| StarRefusal {
            at: r.at,
            path: StarPath::default(),
            why: r.why,
        })
    }
}

/// Decode the C structure described by `desc` from `bytes` starting at byte offset `at`,
/// returning a [`protoarc_view::View`] whose per-field `carrier` and `read` [`ByteRegion`]s
/// point directly into `bytes` (so `part.carrier.prove_in(&arc, &alg)` proves a single field
/// against the enclosing `ProtoArc` root, e.g. a single 4 KiB guest-RAM page!).
///
/// Under a fixed ABI or explicit `Placement`, every field sits at a statically known offset,
/// so each leaf field's `carrier` and `read` region cover strictly its own bit span (shifted
/// by `at * 8`), independent of sibling fields.
pub fn view(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &dyn Bytes,
    at: u64,
) -> Result<Read<View>, LayoutError> {
    let traced = Traced::new(bytes);
    let src = BytesAsSource(&traced);
    let decoded = match from_layout(scheme, pool, desc, &src, at, RedactionMode::None) {
        Ok(decoded) => decoded,
        Err(LayoutError::Refused(refusal)) => {
            let why = format!("{} (path {})", refusal.why, refusal.path);
            return Ok(Read {
                outcome: Err(ViewRefusal::new(refusal.at, why)),
                read: traced.into_region(),
            });
        }
        Err(err) => return Err(err),
    };

    let base_bits = at.checked_mul(8).ok_or_else(|| {
        LayoutError::Refused(StarRefusal {
            at,
            path: StarPath::default(),
            why: "structure bit offset overflow".to_string(),
        })
    })?;
    let spans = &decoded.spans;
    let holds = |outer: &Span, inner: &Span| {
        let (outer, inner) = (&outer.path.0, &inner.path.0);
        inner.len() > outer.len() && inner.starts_with(outer)
    };
    let mut parts = BTreeMap::new();
    for (i, span) in spans.iter().enumerate() {
        if spans.get(i + 1).is_some_and(|next| holds(span, next)) || span.path.0.is_empty() {
            continue;
        }
        let bits = (base_bits + span.bits.start)..(base_bits + span.bits.end);
        let part = Part {
            carrier: bytes.carrier(bits.clone()),
            read: bytes.read_region(bits),
        };
        parts.insert(path_in_node(&span.path), part);
    }

    Ok(Read {
        outcome: Ok(View {
            node: decoded.node,
            parts,
            // Fixed-offset C structs have a static shape decided by the schema/lowering, not by
            // runtime framing bytes inside the struct.
            shape: ByteRegion::new(),
            rest: ByteRegion::new(),
        }),
        read: traced.into_region(),
    })
}

fn path_in_node(path: &StarPath) -> FieldPath {
    let mut steps: Vec<PathStep> = Vec::new();
    for step in &path.0 {
        match *step {
            Step::Field(number) => steps.push(PathStep::field(number)),
            Step::Index(index) => {
                if let Some(last) = steps.last_mut() {
                    *last = PathStep::index(last.field_number, index as usize);
                }
            }
            Step::Decoded | Step::Followed => {}
            _ => {}
        }
    }
    FieldPath::new(steps)
}
