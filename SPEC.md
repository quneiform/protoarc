# `protoarc` Specification (v0.1 Draft)

Status: **v0.1 in progress** (aligned with Qune 0.5 / architecture rev 12; independent crate with zero dependency on `qune`).

---

## 1. Purpose

Systems that evaluate standing derivations, speculative previews, and versioned snapshots over large protobuf values (CAD/IFC models, 3D scenes, financial deployments) pay a high cost when every edit clones or re-serializes whole messages.

`protoarc` models each protobuf message as an **immutable, structurally shared, content-addressed field tree** (`ProtoArc`) built alongside `buffa`:

```text
fork(prior: &ProtoArc, diff: &FieldDiff) -> ProtoArc
```

`fork` preserves the logical object's identity (e.g. a `ThingRef` held by the caller), copies only the nodes along the paths modified by `diff`, shares all untouched subtrees via `Arc` (hot) or `Digest` (cold), and yields a deterministic canonical root digest.

---

## 2. Core Data Model

### 2.1 `ProtoArc` and `ProtoNode`

```rust
pub struct Digest(pub [u8; 32]); // SHA-256

pub enum NodeRef {
    /// In-memory structurally shared node (O(1) clone, O(1) ptr_eq).
    Hot(Arc<ProtoNode>),
    /// Content-addressed reference to a node in a BlockStore (not yet hydrated).
    Cold(Digest),
}

pub struct ProtoNode {
    /// Canonical SHA-256 digest of this node (computed lazily or eagerly on freeze).
    pub digest: Digest,
    /// Fields keyed by protobuf field number, in ascending order.
    pub fields: BTreeMap<u32, FieldValue>,
    /// Preserved unknown fields in wire order for faithful round-trips.
    pub unknown: Vec<UnknownField>,
}
```

`FieldValue` distinguishes:
- **Scalar** (canonical proto3 value; default-valued scalars are omitted from `fields`).
- **Bytes / String** (small inline `Arc<[u8]>` or a pinned `FrozenLeaf` handle backed by an immutable `mmap` slab).
- **Message** (`NodeRef` — hot `Arc<ProtoNode>` or cold `Digest`).
- **Repeated** (inline small `Arc<[FieldValue]>` or chunked persistent sequence tree for large lists).
- **Map** (sorted `BTreeMap<MapKey, FieldValue>` or content-addressed HAMT/Prolly tree for large maps).

### 2.2 Frontier Tree (Optional Composition)

A Frontier state at cut `c` is itself a persistent map `ObjectId -> ProtoArc`. Forking a Frontier is `O(1)`; diffing two cuts walks only nodes whose root `Digest`s differ.

---

## 3. Canonical Proto3 Tree-Hash Rules

Standard protobuf wire encoding is not canonical. `protoarc` defines a single deterministic digest over `ProtoNode`:

1. **Domain separation**: Every node hash is domain-separated by node kind (`message`, `list_chunk`, `map_chunk`, `leaf_bytes`, `unknown`).
2. **Proto3 default omission**: Scalar fields equal to their proto3 default (`0`, `false`, `""`, `b""`, enum `0`) are omitted from `fields` so adding a new optional/default field in a newer schema never invalidates historical hashes.
3. **Field ordering**: Known fields are hashed in ascending protobuf field-number order.
4. **Map ordering**: Map entries are hashed in canonical sorted key order (byte-lexicographic for strings/bytes, numeric ascending for integers, `false < true` for bools).
5. **Unknown fields**: Unknown fields are hashed as raw `(field_number, wire_type, raw_bytes)` leaves in a dedicated domain-separated section so round-trips through `from_wire` / `to_wire` preserve exact unknown bytes without loss.
6. **Sub-message sharing**: A `Message` field contributes its child's 32-byte `Digest` (not re-encoded child bytes), so `Hot(Arc<ProtoNode>)` and `Cold(Digest)` produce the **exact same parent hash**.

---

## 4. `FieldMask`, Diffs, and CEL Integration

- **Field paths**: Identified by protobuf field-number path with optional repeated index or typed map key per step (aligning 1-to-1 with Qune 0.5 `A7` / `buf.validate.FieldPath`), giving `O(depth)` lookup without string parsing.
- **`FieldMask` intersection**: Given a binding's static `FieldMask` (extracted from a CEL pattern or reading declaration) and a `FieldDiff`, `diff.intersects(mask)` runs in `O(|diff|)` without walking untouched subtrees.
- **Masked projection**: `arc.project(mask)` returns a pruned `ProtoArc` (or witness block set) containing only the paths in `mask`, with untouched siblings collapsed to `Cold(Digest)` commitments.
- **Synchronous CEL evaluation**: CEL expressions evaluate synchronously over `ProtoArc` using runtime descriptors (`buffa` + `protox`), touching only masked fields.

---

## 5. `buffa` Interop and Frozen-Leaf `mmap`

### 5.1 Wire Interop
- `ProtoArc::from_wire(descriptor, bytes: &[u8]) -> Result<ProtoArc, DecodeError>`
- `ProtoArc::to_wire(&self) -> Vec<u8>`
- Round-trip invariant: decoding a valid proto3 message to `ProtoArc` and re-encoding produces semantically identical bytes with all unknown fields preserved, and `buffa::View<'a>` reads identical field values.

### 5.2 Frozen-Leaf `mmap` (`feature = "mmap"`, optional)
- Large immutable leaves (`bytes`, strings, packed numeric arrays, or pre-encoded sub-messages) may be **frozen** into an append-only, read-only `mmap` slab (`SlabPin`) aligned to 8-byte boundaries.
- **Soundness boundary**:
  - Pages in a frozen slab are strictly append-only and never mutated or truncated while any `SlabPin` is live (enforced by OS `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW` on Linux `memfd` and Host-owned immutable files on macOS).
  - Rust callers receive `buffa::View<'a>` or aligned `&[f64]` / `&[u8]` slices borrowing from the `SlabPin` with zero copy and zero re-deserialization.
  - Native/subprocess cross-language containers receive `(fd, offset, len)` mapped `PROT_READ` (OS-enforced immutability; no Rust borrow-checker assumptions cross process boundaries).
  - Container outputs are written to a separate slab/pipe and copied once into Host-owned memory before hashing and validation (preventing TOCTOU races).

### 5.3 Wasm Containers
- Standard Wasm guests have isolated linear memory; the Host copies only the leaves in the invocation's `FieldMask` into the guest.
- Long-lived Wasm workers may cache copied immutable leaves by `Digest` to avoid re-copying unchanged subtrees across invocations.

---

## 6. Remote / Lazy Hydration (Layered Above `protoarc`)

`protoarc` never performs async or network I/O inside field getters. Remote object access is a two-phase pattern built above `protoarc`:

1. **Plan & Prefetch**: Collect missing `Cold(Digest)` hashes along the requested `FieldMask`, fetch them in one batch over a transport/Connection, and insert them into a local `BlockStore`.
2. **Synchronous Read**: Hydrate `Cold(Digest)` -> `Hot(Arc<ProtoNode>)` from the local `BlockStore` and run pure synchronous reads / CEL / `buffa::View` access.

---

## 7. Phased Implementation Plan

| Phase | Scope | Target Size | Acceptance |
|---|---|---:|---|
| **v0.1** | `ProtoNode`, `ProtoArc`, `fork(prior, diff)`, canonical SHA-256 tree-hash, unknown-field preservation, `FieldMask` intersection/projection, `from_wire`/`to_wire` with `buffa` interop. | ~1.5k–2.5k LOC | Property/fuzz tests: wire round-trip, canonical hash invariance under field/map reordering and default-field addition, `O(1)` `Arc::ptr_eq` sharing on untouched siblings. |
| **v0.2** | `BlockStore` trait (`MemStore`), `Cold(Digest)` dehydration/hydration, chunked large `repeated`/`map` trees, `no_std` Merkle field-inclusion proof verifier. | ~2.5k–3.5k LOC | Proof verification passes in `no_std`; editing 1 entry in a 10k-element map rehashes `O(log N)` nodes. |
| **v0.3** | Optional `feature = "mmap"` 8-byte-aligned frozen-leaf slab (`SlabPin`) + cross-language read-only `mmap` fixture test. | ~0.5k–1k LOC | Zero-copy `buffa::View` + aligned numeric slice test; subprocess write-fault (`SIGSEGV`) test on `PROT_READ` slab. |
