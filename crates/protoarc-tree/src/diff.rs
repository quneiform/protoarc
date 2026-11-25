use crate::path::{FieldMask, FieldPath};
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

    /// Returns `true` if any edit in this diff overlaps any path in `mask`.
    /// Runs in `O(|diff| * |mask|)` without touching the `ProtoArc` tree.
    pub fn intersects(&self, mask: &FieldMask) -> bool {
        self.edits.iter().any(|e| mask.matches_path(&e.path))
    }
}
