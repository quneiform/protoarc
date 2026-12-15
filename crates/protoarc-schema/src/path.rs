//! Typed field paths into a derived message.
//!
//! The derive gives each message type `T` a `T::paths()` builder whose methods follow its
//! fields; every step is a `const fn`, so a path is a constant:
//!
//! ```ignore
//! const POOL_PRICE: Path<Market, u64> = Market::paths().pools_at(0).price();
//! ```
//!
//! A message or data-enum field's method returns the field's own builder (call `.path()` on
//! it for the path to the field itself); a scalar or enum field's method returns the
//! [`Path`]. A `Vec<T>` field `xs` has `xs()`, the path to the whole list, and `xs_at(i)`,
//! to one element. A data enum's builder has one method per variant, to that variant's
//! message.
//!
//! A [`Path`] converts to protoarc's two path forms: [`Path::to_field_path`], the numbered
//! [`protoarc_rule::FieldPath`] a `ProtoArc` is read and written by, and
//! [`Path::to_canonical`], the descriptor-resolved [`protoarc_wire::CanonicalFieldPath`].
//! Both are exact: a step is a field number and, for a list element, an index, which both
//! forms hold as they are. `Path` exists because a constant cannot hold those forms' `Vec`;
//! it is the same steps in a fixed array, typed by root and leaf.
//!
//! A path through a data enum names the variant's field number in the wrapper message, whose
//! descriptor marks it a member of the wrapper's oneof, so two variants' paths classify as
//! oneof siblings (`protoarc_wire::classify_overlap`).

use std::fmt;
use std::marker::PhantomData;

use protoarc_rule::{FieldPath, PathStep};
use protoarc_wire::{CanonicalFieldPath, CanonicalStep, CanonicalSubscript};

use crate::Described;

/// The deepest path [`Path`] holds. Building a deeper one fails constant evaluation (or
/// panics at run time).
pub const MAX_PATH_DEPTH: usize = 16;

/// One step: a field number, and an element index when the field is repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Step {
    pub field_number: u32,
    pub index: Option<usize>,
}

const EMPTY_STEP: Step = Step {
    field_number: 0,
    index: None,
};

/// A path from the root message `Root` to a value of type `Leaf`.
pub struct Path<Root, Leaf> {
    steps: [Step; MAX_PATH_DEPTH],
    len: usize,
    _types: PhantomData<fn() -> (Root, Leaf)>,
}

impl<Root, Leaf> Clone for Path<Root, Leaf> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Root, Leaf> Copy for Path<Root, Leaf> {}

impl<Root, Leaf> PartialEq for Path<Root, Leaf> {
    fn eq(&self, other: &Self) -> bool {
        self.steps() == other.steps()
    }
}
impl<Root, Leaf> Eq for Path<Root, Leaf> {}

impl<Root, Leaf> fmt::Debug for Path<Root, Leaf> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.steps()).finish()
    }
}

impl<Root> Path<Root, Root> {
    /// The empty path: the root message itself.
    pub const fn root() -> Self {
        Path {
            steps: [EMPTY_STEP; MAX_PATH_DEPTH],
            len: 0,
            _types: PhantomData,
        }
    }
}

impl<Root, Leaf> Path<Root, Leaf> {
    /// This path one field further; `index` selects one element of a repeated field.
    pub const fn then<Next>(self, field_number: u32, index: Option<usize>) -> Path<Root, Next> {
        assert!(
            self.len < MAX_PATH_DEPTH,
            "field path deeper than MAX_PATH_DEPTH"
        );
        let mut steps = self.steps;
        steps[self.len] = Step {
            field_number,
            index,
        };
        Path {
            steps,
            len: self.len + 1,
            _types: PhantomData,
        }
    }

    pub const fn steps(&self) -> &[Step] {
        self.steps.split_at(self.len).0
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The numbered `FieldPath` a `ProtoArc` is addressed by.
    pub fn to_field_path(&self) -> FieldPath {
        FieldPath::new(
            self.steps()
                .iter()
                .map(|s| match s.index {
                    None => PathStep::field(s.field_number),
                    Some(i) => PathStep::index(s.field_number, i),
                })
                .collect(),
        )
    }
}

impl<Root, Leaf> From<Path<Root, Leaf>> for FieldPath {
    fn from(path: Path<Root, Leaf>) -> Self {
        path.to_field_path()
    }
}

impl<Root: Described, Leaf> From<Path<Root, Leaf>> for CanonicalFieldPath {
    fn from(path: Path<Root, Leaf>) -> Self {
        path.to_canonical()
    }
}

impl<Root: Described, Leaf> Path<Root, Leaf> {
    /// The descriptor-resolved path, named by the root's full name.
    pub fn to_canonical(&self) -> CanonicalFieldPath {
        CanonicalFieldPath {
            schema_full_name: Root::TYPE.full_name.to_owned(),
            steps: self
                .steps()
                .iter()
                .map(|s| CanonicalStep {
                    field_number: s.field_number,
                    subscript: s.index.map(|i| CanonicalSubscript::Index(i as u64)),
                })
                .collect(),
        }
    }
}
