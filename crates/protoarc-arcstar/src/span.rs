// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a decoder reads from and what it returns: paths, spans, refusals.

use core::fmt;
use core::ops::Range;
use std::borrow::Cow;

use protoarc_tree::ProtoNode;

/// One step of a [`StarPath`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Step {
    /// Into the field with this number.
    Field(u32),
    /// Into this entry of a repeated field.
    Index(u32),
    /// Into bytes that hold another encoding.
    Decoded,
    /// Across a pointer.
    Followed,
}

/// Where a value is, from the root message. Displays as `1.10[2].3!.1*`: `!` is
/// [`Step::Decoded`] and `*` is [`Step::Followed`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StarPath(pub Vec<Step>);

impl fmt::Display for StarPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, step) in self.0.iter().enumerate() {
            match step {
                Step::Field(number) if i == 0 => write!(f, "{number}")?,
                Step::Field(number) => write!(f, ".{number}")?,
                Step::Index(index) => write!(f, "[{index}]")?,
                Step::Decoded => f.write_str("!")?,
                Step::Followed => f.write_str("*")?,
            }
        }
        Ok(())
    }
}

/// The bits one value occupies in the subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub path: StarPath,
    pub bits: Range<u64>,
    /// For DER, the content range inside `bits`, also in bits.
    pub content: Option<Range<u64>>,
}

/// Why a decode stopped.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("refused at byte {at} (path {:?}): {why}", .path.to_string())]
pub struct Refusal {
    /// Byte position in the subject.
    pub at: u64,
    /// The path reached.
    pub path: StarPath,
    pub why: String,
}

/// A decoded value and where each part of it came from.
#[derive(Clone, Debug)]
pub struct Decoded {
    pub node: ProtoNode,
    pub spans: Vec<Span>,
}

/// Bytes addressed by position.
pub trait ByteSource {
    /// Exactly `len` bytes from `at`. When some are not available, the [`Refusal`]'s `at` is the
    /// first position that is not, and its path is empty: a source does not know the path.
    fn read(&self, at: u64, len: usize) -> Result<Cow<'_, [u8]>, Refusal>;
}

impl ByteSource for [u8] {
    fn read(&self, at: u64, len: usize) -> Result<Cow<'_, [u8]>, Refusal> {
        usize::try_from(at)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(len)?))
            .map(Cow::Borrowed)
            .ok_or_else(|| Refusal {
                at: at.max(self.len() as u64),
                path: StarPath::default(),
                why: format!(
                    "{len} bytes at {at} run past the end of {} bytes",
                    self.len()
                ),
            })
    }
}
