---
title: "\\textbf{protoarc: Immutable Copy-on-Write Protobuf Trees with Structural Merkle Hashing}"
author: "Brian Retford (Quneiform) \\and Gemini (Google DeepMind)"
date: "v0.1 Technical Note"
documentclass: article
classoption:
  - twocolumn
  - 10pt
geometry:
  - margin=0.62in
  - columnsep=0.24in
header-includes:
  - \usepackage[T1]{fontenc}
  - \usepackage{lmodern}
  - \usepackage{microtype}
  - \usepackage{booktabs}
  - \usepackage{amsmath,amssymb}
  - \makeatletter
  - \renewcommand\section{\@startsection{section}{1}{\z@}{-1.6ex \@plus -0.5ex \@minus -0.2ex}{0.7ex \@plus 0.2ex}{\normalfont\normalsize\bfseries}}
  - \makeatother
  - \setlength{\parskip}{2pt}
  - \setlength{\parindent}{0.9em}
  - \pagestyle{empty}
  - \sloppy
abstract: |
  Streaming state manifolds that evaluate standing derivations, speculative previews, and multi-frontier histories over structured Protocol Buffer values suffer severe memory and CPU overhead when every field edit clones or re-serializes entire messages. We present \texttt{protoarc}, a standalone Rust crate implementing immutable, structurally shared, content-addressed protobuf trees (\texttt{ProtoArc}). Each \texttt{ProtoNode} preserves explicit field presence (aligned with Protobuf Edition~2023), carries an algorithm-tagged 4-part structural \texttt{TreeHash}, and supports \texttt{NodeRef::Hot}/\texttt{Cold} commitments with identical parent hashes. Native 4-ary Merkle bucketing provides $O(\log_4 N)$ copy-on-write forks and inclusion proofs for wide collections. Always-on \texttt{buffa-reflect} integration canonicalizes wire-reordered inputs, while an optional read-only \texttt{mmap} slab (\texttt{SlabPin}) enables zero-copy \texttt{buffa::MessageView} reads. Standalone benchmarks across 5,000 forked trees show 14$\times$--193$\times$ heap reduction and 32$\times$ less node churn with 4-ary buckets; contrasting in-situ Frontier measurements reveal that retained posit logs dominate whole-process RAM unless offloaded, clarifying the architectural boundary between state trees and log storage.
---

# 1. Introduction & Motivation

Multi-frontier streaming manifolds maintain many concurrent, branching views of structured domain state---such as CAD/IFC assemblies, 3D scenes, and financial deployments---where each frontier advances by admitting typed diffs (*posits*) and evaluating standing derivations or speculative previews. When domain objects are represented as standard mutable Protocol Buffer structs or opaque serialized byte buffers, branching a frontier or applying a single-field edit forces $O(|M|)$ message cloning, full re-serialization, and $O(|M|)$ equality checks across untouched subtrees.

`protoarc` addresses this gap by modeling each protobuf message as an **immutable, structurally shared, content-addressed field tree** (`ProtoArc`). Applying a targeted diff via `fork(prior, diff)` copies only the $O(\text{depth})$ spine along edited paths while sharing untouched siblings by `Arc` pointer in memory and by 32-byte structural `TreeHash` in a `BlockStore`. Subtree equality reduces to $O(1)$ `Arc::ptr_eq` (hot) or `TreeHash` comparison (cold). Critically, `protoarc` is a pure synchronous state-value layer: it performs no network I/O, no cross-object orchestration, and does not replace an ordered posit journal.

# 2. Data Model

A `ProtoArc` wraps an `Arc<ProtoNode>` root. Each `ProtoNode` stores: (1) its eagerly computed algorithm-tagged `TreeHash`, (2) a `BTreeMap<u32, FieldValue>` keyed by ascending protobuf field number, and (3) a `Vec<UnknownField>` preserving unrecognized wire tags for lossless round-trips. Child messages are held through `NodeRef`:

- **`NodeRef::Hot(Arc<ProtoNode>)`**: in-memory structurally shared child ($O(1)$ clone and `ptr_eq`).
- **`NodeRef::Cold(TreeHash)`**: dehydrated commitment to a node in a `BlockStore`, hydrated lazily via `hydrate_path`.

**Explicit Field Presence.** Aligned with Protobuf Edition~2023 and `proto3 optional`, `ProtoNode` preserves explicitly set default values (`Scalar::Int32(0)`, `Scalar::Bool(false)`, `""`, `b""`) in `fields`, keeping `EditOp::Set(0)` strictly distinct from `EditOp::Remove` in both `get()` and `TreeHash`.

**Paths, Masks, and COW `fork`.** Addressing uses numbered `FieldPath`s (`Vec<PathStep>`, each carrying a `field_number` and optional `Subscript::Index` or `Subscript::Key`), matching `buf.validate.FieldPath` without string parsing. `FieldDiff::intersects` tests overlap against a `FieldMask` in $O(|\text{diff}| \cdot |\text{mask}|)$ without traversing the tree. `ProtoArc::fork` clones only the $O(\text{depth})$ nodes along modified paths; untouched child messages keep identical `Arc` pointers. `ProtoArc::project` prunes unselected fields and collapses untouched sub-messages to `NodeRef::Cold(TreeHash)`.

# 3. 4-Tuple Merkle Encoding & $O(\log_4 N)$ Collections

Standard protobuf wire encoding is non-canonical: field order, map entry order, and varint representations vary across encoders. `protoarc` therefore defines `TreeHash` as an algorithm-tagged pair (`HashAlgorithm::Sha256 = 1`, `[u8; 32]`) computing a **structural tree hash** over the decoded `ProtoNode`, never a hash of raw wire bytes.

**4-Part Node Hash.** Each `ProtoNode` hashes a domain-separated 4-part sequence:
{\small
$$
\begin{aligned}
\mathrm{TreeHash}(N) &= \mathrm{SHA256}\big(\,
  \text{1.\ } \texttt{"protoarc:v1:message"}, \\
&\quad \text{2.\ } |N.\text{fields}|_{\text{le64}},\;
  \text{3.\ } [(f_{\text{le32}}, \text{tag}_8, \mathrm{enc}(v))]_{f \in \text{asc}}, \\
&\quad \text{4.\ } \mathrm{opt}(\texttt{"protoarc:v1:unknown"}, |U|_{\text{le64}}, U)\big).
\end{aligned}
$$
}
Kind tags separate scalars (`0x01`), bytes / `FrozenBytes` (`0x02`), strings (`0x03`), message refs (`0x04`), repeated lists (`0x05`), and maps (`0x06`, sorted by canonical `MapKey`). A `FieldValue::Message` contributes `(0x04, alg, child_hash[32])`, guaranteeing **`Hot`/`Cold` hash invariance**: dehydrating any subtree to `NodeRef::Cold` leaves every ancestor `TreeHash` bit-for-bit unchanged.

**4-Tuple Inclusion Proof.** `ProtoArc::prove` emits a self-contained `FieldProof` whose per-level `ProofStep` is a 4-tuple of `step` (`PathStep`), `sibling_fields`, `collection_siblings`, and `unknown`, with all sibling child messages dehydrated to `Cold(TreeHash)`. `verify_proof` reconstructs each `ProtoNode` bottom-up from the leaf value and checks equality with `root`, rejecting any tampered value, index, sibling, or path.

**4-Ary Merkle Collections.** Rehashing a flat `Repeated` field on a single-element edit costs $O(N)$. `merkle_collection` provides `build_4ary_merkle_tree` and `merkle_4ary_path`, grouping leaf `ProtoNode`s into balanced 4-ary internal `ProtoNode` buckets using field numbers `1..=4`. Editing one leaf among $N$ elements clones and rehashes only $\lceil \log_4 N \rceil + 1$ nodes (e.g., 5 nodes for $N=256$), shares the 3 untouched sibling subtrees at every level by `Arc::ptr_eq`, and produces $O(\log_4 N)$ `FieldProof`s with at most 3 sibling hashes per level.

# 4. `buffa` Interop, Frozen-Leaf `mmap`, & Safety

**Descriptor-Guided Decoding.** `protoarc` depends unconditionally on `buffa` and `buffa-reflect` (v0.9.2). `ProtoArc::from_wire` decodes wire payloads against a `MessageDescriptor` via `DynamicMessage` into canonical `BTreeMap`-ordered `ProtoNode`s and sorted maps. Consequently, two wire-reordered encodings of the same protobuf message decode to identical `ProtoNode`s and identical `TreeHash`es. A schemaless `from_wire_raw` helper remains available for byte-exact unknown-field round-trips when no descriptor is present, explicitly documented as non-canonicalizing.

**Frozen-Leaf `mmap` (`feature = "mmap"`).** Large immutable payloads (dense vectors, pre-encoded sub-messages) can be appended into an 8-byte-aligned `SlabBuilder` and sealed into an immutable read-only (`PROT_READ`) `SlabPin`. `FrozenLeaf` handles borrow directly from the mapping for zero-copy `&[u8]`, `&[f64]`, and `&[u64]` slices, and expose `FrozenLeaf::as_buffa_view` for zero-copy `buffa::MessageView<'a>` decoding whose `&str`/`&[u8]` fields point directly inside the `SlabPin` pages. `FieldValue::FrozenBytes` hashes identically to inline `FieldValue::Bytes`.

**Decode Safety (`DecodeOptions`).** Block decoding (`decode_node_block_with`, `from_cold_with`, `hydrate_path_with`) enforces length-vs-buffer bounds unconditionally in all modes so malformed element counts can never trigger OOM allocations. Recursion is bounded by `max_depth` (default `Some(64)`). `DecodeOptions::untrusted()` (default) verifies every loaded block's `TreeHash` against its requested key; `DecodeOptions::trusted()` skips hash recomputation on trusted local stores while retaining all structural bounds checks.

# 5. Preliminary Evaluation & Lessons

We evaluated `protoarc` in two settings: (1) standalone microbenchmarks over 5,000 forked trees with targeted single-field diffs, and (2) an in-situ multi-frontier runtime prototype integrating `ProtoArc` as the per-frontier materialized state tree.

\begin{table}[t]
\centering
\scriptsize
\setlength{\tabcolsep}{3.5pt}
\begin{tabular}{@{}llll@{}}
\toprule
\textbf{Workload} & \textbf{Baseline} & \textbf{\texttt{protoarc}} & \textbf{Outcome} \\
\midrule
5,000 forked trees & Full clone & COW tree & \textbf{14$\times$--193$\times$ heap} \\
Wide list edits & Flat list & 4-ary tree & \textbf{32$\times$ less churn} \\
In-situ Frontier & Full state & COW + log & Log-dominated \\
\bottomrule
\end{tabular}
\caption{Standalone COW sharing vs.\ in-situ Frontier RSS.}
\end{table}

In standalone workloads, structural sharing reduces live heap footprint across 5,000 forked snapshots by **14$\times$ to 193$\times$** depending on message width and nesting depth, and replacing flat repeated collections with 4-ary Merkle buckets cuts per-edit node churn by **32$\times$**.

In the in-situ Frontier prototype, however, whole-process resident memory remained dominated by **retained in-memory posit logs** rather than the materialized state trees themselves. This negative-space result clarifies an important architectural boundary: `protoarc` eliminates redundant state-tree duplication across concurrent frontiers, but realizing end-to-end RAM savings requires pairing `ProtoArc` with cold/offloaded log storage (`BlockStore` or append-only disk segments) rather than pinning full posit histories in heap memory.

# 6. Conclusion

`protoarc` v0.1 delivers a compact, self-contained Rust foundation for immutable COW protobuf trees with algorithm-tagged structural `TreeHash`es, explicit presence, descriptor-guided `buffa` canonicalization, native $O(\log_4 N)$ 4-ary Merkle collections, verifiable 4-tuple inclusion proofs, and optional zero-copy `mmap` slabs. Future work targets a `no_std + alloc` proof verifier and OS-level `memfd` sealing for cross-process slab sharing.
