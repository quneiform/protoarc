// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::path::FieldPath;
use crate::value::FieldValue;

/// Single edit operation at a `FieldPath`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum EditOp {
    Set(FieldValue),
    Remove,
}

/// A targeted edit inside a `FieldDiff`.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldEdit {
    pub path: FieldPath,
    pub op: EditOp,
}

impl FieldEdit {
    pub fn set(path: FieldPath, value: FieldValue) -> Self {
        Self {
            path,
            op: EditOp::Set(value),
        }
    }

    pub fn remove(path: FieldPath) -> Self {
        Self {
            path,
            op: EditOp::Remove,
        }
    }
}

/// A batch of field-level edits applied atomically by `ProtoArc::fork`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FieldDiff {
    edits: Vec<FieldEdit>,
}

impl FieldDiff {
    pub fn new(edits: Vec<FieldEdit>) -> Self {
        Self { edits }
    }

    pub fn push(&mut self, edit: FieldEdit) {
        self.edits.push(edit);
    }

    pub fn edits(&self) -> &[FieldEdit] {
        &self.edits
    }

    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    /// Returns `true` if any edit in this diff overlaps any of `paths`.
    /// Runs in `O(|diff| * |paths|)` without touching the `ProtoArc` tree.
    pub fn intersects(&self, paths: &[FieldPath]) -> bool {
        self.edits
            .iter()
            .any(|e| paths.iter().any(|p| p.overlaps(&e.path)))
    }
}
