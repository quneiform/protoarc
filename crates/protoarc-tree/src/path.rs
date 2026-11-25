pub use protoarc_rule::{FieldPath, PathStep, Subscript};

/// A set of `FieldPath`s selecting a subset of a `ProtoArc` tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldMask {
    paths: Vec<FieldPath>,
}

impl FieldMask {
    pub fn new(paths: Vec<FieldPath>) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &[FieldPath] {
        &self.paths
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Returns `true` if any path in the mask overlaps `path`.
    pub fn matches_path(&self, path: &FieldPath) -> bool {
        self.paths.iter().any(|p| p.overlaps(path))
    }

    /// Returns the sub-mask for descending into `field_number`.
    pub(crate) fn descend_field(&self, field_number: u32) -> MaskDescent {
        let mut sub_paths = Vec::new();
        for p in &self.paths {
            let Some((first, rest)) = p.steps().split_first() else {
                return MaskDescent::All;
            };
            if first.field_number != field_number {
                continue;
            }
            if rest.is_empty() && first.subscript.is_none() {
                return MaskDescent::All;
            }
            if !rest.is_empty() {
                sub_paths.push(FieldPath::new(rest.to_vec()));
            } else {
                // Leaf subscript selection on a collection: keep the collection.
                return MaskDescent::All;
            }
        }
        if sub_paths.is_empty() {
            MaskDescent::None
        } else {
            MaskDescent::Sub(FieldMask::new(sub_paths))
        }
    }
}

pub(crate) enum MaskDescent {
    None,
    All,
    Sub(FieldMask),
}
