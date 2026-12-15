//! The shapes `#[derive(Schema)]` refuses at compile time, each held by a `compile_fail`
//! example (trybuild is not in this tree's lock; documentation examples are the
//! zero-dependency compile-fail check). The example that compiles shows the baseline.
//!
//! The baseline compiles:
//!
//! ```
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Fine")]
//! struct Fine {
//!     #[schema(tag = 1)]
//!     count: u64,
//! }
//! ```
//!
//! `f32` is refused: floats break content addressing.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Float")]
//! struct Float {
//!     #[schema(tag = 1)]
//!     price: f32,
//! }
//! ```
//!
//! `f64` is refused, inside a wrapper too.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Double")]
//! struct Double {
//!     #[schema(tag = 1)]
//!     prices: Vec<f64>,
//! }
//! ```
//!
//! A float behind a type alias still fails: `f64` has no `ProtoValue` impl.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! type Price = f64;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Aliased")]
//! struct Aliased {
//!     #[schema(tag = 1)]
//!     price: Price,
//! }
//! ```
//!
//! Tuples are refused: declare a struct.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Tuple")]
//! struct Tuple {
//!     #[schema(tag = 1)]
//!     pair: (u64, u64),
//! }
//! ```
//!
//! Maps are refused: use `Vec` of an entry struct.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Map")]
//! struct Map {
//!     #[schema(tag = 1)]
//!     balances: std::collections::BTreeMap<String, u64>,
//! }
//! ```
//!
//! References are refused: own the value.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Borrowed")]
//! struct Borrowed {
//!     #[schema(tag = 1)]
//!     symbol: &'static str,
//! }
//! ```
//!
//! A field without a tag is refused: numbers are published, never assigned.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Untagged")]
//! struct Untagged {
//!     count: u64,
//! }
//! ```
//!
//! A type without a schema name is refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! struct Unnamed {
//!     #[schema(tag = 1)]
//!     count: u64,
//! }
//! ```
//!
//! Two fields with one tag are refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Twice")]
//! struct Twice {
//!     #[schema(tag = 1)]
//!     a: u64,
//!     #[schema(tag = 1)]
//!     b: u64,
//! }
//! ```
//!
//! An open enum without a zero value is refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.NoZero")]
//! enum NoZero {
//!     #[schema(tag = 1)]
//!     One,
//! }
//! ```
//!
//! A tuple variant is refused: name its fields.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.TupleVariant")]
//! enum TupleVariant {
//!     #[schema(tag = 1)]
//!     Amount(u64),
//! }
//! ```
//!
//! `Option<Vec<T>>` is refused: a repeated field has no presence.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.MaybeList")]
//! struct MaybeList {
//!     #[schema(tag = 1)]
//!     xs: Option<Vec<u64>>,
//! }
//! ```
//!
//! Integers protobuf has no scalar for are refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Small")]
//! struct Small {
//!     #[schema(tag = 1)]
//!     flags: u16,
//! }
//! ```
//!
//! Generic types are refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Generic")]
//! struct Generic<T> {
//!     #[schema(tag = 1)]
//!     value: T,
//! }
//! ```
//!
//! Protobuf's reserved field numbers are refused.
//!
//! ```compile_fail
//! use protoarc_schema::Schema;
//! #[derive(Schema)]
//! #[schema(name = "example.refuse.v1.Reserved")]
//! struct Reserved {
//!     #[schema(tag = 19000)]
//!     count: u64,
//! }
//! ```
