# protoarc

**Manifold-native immutable copy-on-write protobuf trees over `buffa`.**

`protoarc` provides an `Arc`-like persistent value abstraction (`ProtoArc`) for protobuf messages:

- **`O(1)` clone & fork**: Forking an earlier object or Frontier state shares every untouched sub-message by `Arc` pointer in memory and by canonical content digest on disk.
- **Granular copy-on-write (`fork(prior, diff)`)**: Applying a field-level diff clones only the spine along the edited field paths; untouched siblings keep their exact pointers and hashes.
- **`O(1)` subtree equality**: Two cuts can compare subtrees by `Arc::ptr_eq` (hot) or root digest (cold / cross-process), making `ProtoArc` a natural record type for Timely / Differential Dataflow and incremental derivations.
- **`FieldMask`-native reads & CEL**: Static `FieldMask`s skip unchanged subtrees in `O(1)` and read only the fields a predicate or derivation touches.
- **Frozen-leaf `mmap` (optional `feature = "mmap"`)**: Pin immutable leaves into an 8-byte-aligned, append-only read-only `mmap` slab for zero-copy `buffa::View<'a>` reads in Rust and OS-enforced `PROT_READ` sharing with native/subprocess containers across languages.
- **Wasm-friendly**: Standard Wasm guests receive only the leaves matching their `FieldMask` and can cache immutable leaves in linear memory by digest across invocations.

## Non-goals

- **No network or async I/O inside field getters.** `ProtoArc` reads are 100% synchronous over local memory or a local block store. Remote/lazy object hydration is layered above `protoarc` (e.g. via batched prefetch over a Qune `Connection`).
- **No cross-object orchestration or in-place mutation.** `ProtoArc` values are immutable; change propagation across graphs belongs to the manifold (Timely / Differential Dataflow).
- **No replacement for an ordered Posit log.** `ProtoArc` is a materialized state value at a cut, not a journal.

## Documentation

- [`SPEC.md`](SPEC.md) — Data model, canonical proto3 tree-hash rules, `FieldMask` semantics, `buffa` interop, frozen-leaf `mmap` safety contract, and phased implementation plan.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
