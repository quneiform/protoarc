pub use protoarc_rule::{FieldPath, IndexRange, PathStep, Subscript, SubscriptKind};

use crate::node::ArcError;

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

    /// Refuses a mask with a subscript on any step, for the structural prune.
    pub(crate) fn refuse_subscripts(&self) -> Result<(), ArcError> {
        for p in &self.paths {
            if let Some(step) = p.steps().iter().find(|s| s.subscript.is_some()) {
                return Err(ArcError::SubscriptInPrune {
                    field_number: step.field_number,
                });
            }
        }
        Ok(())
    }

    /// Returns the sub-mask for descending into `field_number` in the structural prune.
    ///
    /// A subscripted step on `field_number` is refused rather than widened to the whole
    /// collection; `ProtoArc::disclose` is the projection that honours subscripts.
    pub(crate) fn descend_field(&self, field_number: u32) -> Result<MaskDescent, ArcError> {
        let mut sub_paths = Vec::new();
        for p in &self.paths {
            let Some((first, rest)) = p.steps().split_first() else {
                return Ok(MaskDescent::All);
            };
            if first.field_number != field_number {
                continue;
            }
            if first.subscript.is_some() {
                return Err(ArcError::SubscriptInPrune { field_number });
            }
            if rest.is_empty() {
                return Ok(MaskDescent::All);
            }
            sub_paths.push(FieldPath::new(rest.to_vec()));
        }
        if sub_paths.is_empty() {
            Ok(MaskDescent::None)
        } else {
            Ok(MaskDescent::Sub(FieldMask::new(sub_paths)))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MaskDescent {
    None,
    All,
    Sub(FieldMask),
}
