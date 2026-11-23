use crate::value::MapKey;

/// Element selector on a repeated or map field, aligned 1-to-1 with
/// `buf.validate.FieldPathElement.subscript`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subscript {
    Index(usize),
    Key(MapKey),
}

/// One step in a protobuf field path: a field number with an optional subscript.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathStep {
    pub field_number: u32,
    pub subscript: Option<Subscript>,
}

impl PathStep {
    pub fn field(field_number: u32) -> Self {
        Self {
            field_number,
            subscript: None,
        }
    }

    pub fn index(field_number: u32, index: usize) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Index(index)),
        }
    }

    pub fn key(field_number: u32, key: impl Into<MapKey>) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Key(key.into())),
        }
    }
}

/// A numbered protobuf field path (mirrors `buf.validate.FieldPath`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldPath {
    steps: Vec<PathStep>,
}

impl FieldPath {
    pub fn new(steps: Vec<PathStep>) -> Self {
        Self { steps }
    }

    /// Convenience constructor for a path of plain field numbers (no subscripts).
    pub fn fields(numbers: &[u32]) -> Self {
        Self {
            steps: numbers.iter().copied().map(PathStep::field).collect(),
        }
    }

    pub fn steps(&self) -> &[PathStep] {
        &self.steps
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Returns `true` if `self` and `other` overlap — i.e., one is a prefix of the other.
    ///
    /// At a step where both share the same `field_number`, an unsubscripted step overlaps
    /// any subscripted step on that collection, while distinct subscripts are disjoint.
    pub fn overlaps(&self, other: &FieldPath) -> bool {
        for (a, b) in self.steps.iter().zip(other.steps.iter()) {
            if a.field_number != b.field_number {
                return false;
            }
            match (&a.subscript, &b.subscript) {
                (Some(sa), Some(sb)) if sa != sb => return false,
                _ => {}
            }
        }
        true
    }
}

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
    ///
    /// - `MaskDescent::All`: the mask selects this entire field (no further pruning needed).
    /// - `MaskDescent::Sub(mask)`: descend with the remaining suffix paths.
    /// - `MaskDescent::None`: this field is not selected by the mask.
    pub(crate) fn descend_field(&self, field_number: u32) -> MaskDescent {
        let mut sub_paths = Vec::new();
        for p in &self.paths {
            let Some((first, rest)) = p.steps.split_first() else {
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
                // Leaf subscript selection on a collection: keep the collection for now.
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
