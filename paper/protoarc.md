---
title: "\\textbf{ProtoArc: Sharing and Verifying Versioned Protobuf Messages}"
author: "Brian Retford (Quneiform) \\and Gemini (Google DeepMind)"
date: "v0.1 Technical Note"
documentclass: article
classoption:
  - twocolumn
  - 10pt
geometry:
  - margin=0.58in
  - columnsep=0.24in
header-includes:
  - \usepackage[T1]{fontenc}
  - \usepackage{lmodern}
  - \usepackage{microtype}
  - \usepackage{booktabs}
  - \usepackage{graphicx}
  - \usepackage{amsmath,amssymb}
  - \usepackage{tikz}
  - \usetikzlibrary{positioning,arrows.meta,calc}
  - \makeatletter
  - \renewcommand\section{\@startsection{section}{1}{\z@}{-1.4ex \@plus -0.4ex \@minus -0.2ex}{0.55ex \@plus 0.2ex}{\normalfont\normalsize\bfseries}}
  - \makeatother
  - \setlength{\parskip}{1.8pt}
  - \setlength{\parindent}{0.9em}
  - \pagestyle{empty}
  - \sloppy
abstract: |
  When an application retains prior versions of structured Protocol Buffer messages and deep-clones them to derive new versions, small field edits duplicate unchanged subtrees in memory. We present \texttt{protoarc}, a standalone Rust crate representing a protobuf message as an immutable field tree (\texttt{ProtoArc}) whose unchanged child messages are shared by \texttt{Arc} pointer across live versions and can later be replaced by their 32-byte structural \texttt{TreeHash} without changing any ancestor's root hash. That single invariant unifies copy-on-write branching, cold block-store dehydration, and Merkle field-inclusion proofs. Measured at revision \texttt{0e26598} (prior to always-on \texttt{buffa} integration), \texttt{protoarc} reduced live heap across 5,000 virtual-network frontiers from 4.86\,GiB to 63.70\,MiB (78.1$\times$); in an integrated 256-frontier runtime retaining full posit logs in memory, live heap fell by 112.8\,MiB (3.8\%) while throughput rose from 166 to 226\,ops/s, isolating how much state-tree sharing survives until log history is offloaded.
---

# 1. Introduction

Two architectural studies share a building model. One study changes the finish on a single wall from plaster to cedar. Both versions must remain readable, and both still reference the same geometry. `protoarc` builds a new root for the edited study and shares the unchanged geometry subtree by `Arc` pointer; either study can later replace that subtree with its `TreeHash` and retain the exact same root hash it had before (Figure~\ref{fig:cow}).

\begin{figure}[t]
\centering
\begin{tikzpicture}[
  node distance=4.5mm and 7mm,
  box/.style={draw, rounded corners=2pt, font=\scriptsize\ttfamily, inner sep=2.5pt, align=center},
  hot/.style={-{Stealth[length=4pt]}, thick},
  cold/.style={-{Stealth[length=4pt]}, dashed, thick}
]
  \node[box] (r1) {Study A\\root $h_A$};
  \node[box, right=14mm of r1] (r2) {Study B\\root $h_B$};
  \node[box, below left=6mm and -2mm of r1] (w1) {Wall\\plaster};
  \node[box, below=6mm of $(r1)!0.5!(r2)$] (geo) {Geometry\\(shared \texttt{Arc}, $h_G$)};
  \node[box, below right=6mm and -2mm of r2] (w2) {Wall\\cedar};
  \draw[hot] (r1) -- (w1);
  \draw[hot] (r1) -- node[left, font=\tiny] {\texttt{Hot}} (geo);
  \draw[cold] (r2) -- node[right, font=\tiny] {\texttt{Cold($h_G$)}} (geo);
  \draw[hot] (r2) -- (w2);
\end{tikzpicture}
\caption{Study B edits one wall finish while sharing the unchanged geometry subtree. Dehydrating \texttt{Hot(Arc)} to \texttt{Cold($h_G$)} leaves $h_B$ bit-for-bit identical.}
\label{fig:cow}
\end{figure}

This cost arises whenever an application keeps prior versions of protobuf messages---for collaborative studies, speculative previews, or multi-frontier state---and deep-clones messages to produce new ones. `protoarc` isolates state-tree sharing into a pure synchronous Rust library: no network I/O, no cross-object orchestration, and no journal replacement.

# 2. Data Model & What Scales with Depth

A `ProtoArc` wraps an `Arc<ProtoNode>` root. Each `ProtoNode` stores its algorithm-tagged `TreeHash`, a `BTreeMap<u32, FieldValue>` keyed by ascending protobuf field number, and a `Vec<UnknownField>` preserving unrecognized tags. Child messages are stored via `NodeRef`:

- **`NodeRef::Hot(Arc<ProtoNode>)`**: in-memory shared child ($O(1)$ clone and `Arc::ptr_eq`).
- **`NodeRef::Cold(TreeHash)`**: commitment to a node in a `BlockStore`, hydrated selectively along a `FieldPath` via `hydrate_path`.

**Explicit Presence & Paths.** Aligned with Protobuf Edition~2023 and `proto3 optional`, `ProtoNode` keeps explicitly set default values (`0`, `false`, `""`, `b""`) in `fields`, so `EditOp::Set(0)` remains distinct from `EditOp::Remove`. Addressing uses numbered `FieldPath`s (`field_number` + optional `Subscript::Index` or `Subscript::Key`), the in-memory form of protoarc's `protoarc.FieldPath` proto, which keeps `buf.validate.FieldPath`'s wire numbers and adds a wildcard and an index range for reading through masks (edits refuse both), supporting $O(|\text{diff}| \cdot |\text{mask}|)$ `FieldMask` intersection and `project(mask)` (collapsing untouched child messages to `Cold`).

**What Scales with Depth.** A `ProtoArc::fork(diff)` call batches all edits in `diff` so each touched node along the edited paths is rebuilt and hashed once per fork. Each rebuilt node clones its `BTreeMap` of fields (sharing `Arc<BTreeMap<..>>` maps and untouched `Arc` subtrees in $O(1)$) and reuses cached leaf digests for untouched `bytes`/`string` fields. An ordinary protobuf `repeated` field stays flat (`Arc<[FieldValue]>`), so editing one element rehashes the whole list. To bound internal node width for wide collections, `merkle_collection` provides an **explicitly constructed** 4-ary `MerkleCollection` (`build_4ary_merkle_tree` and bounds-checked `merkle_4ary_path`) wrapping `{ root, len }` over domain-separated bucket nodes (`1..=4`), limiting per-edit rebuilds to $\lceil \log_4 N \rceil + 1$ narrow nodes while sharing the three untouched sibling buckets at every level by `Arc::ptr_eq`.

# 3. `TreeHash` and What a Field Proof Reveals

**What `TreeHash` Identifies.** `TreeHash` is an algorithm-tagged pair (`HashAlgorithm::Sha256 = 1`, `[u8; 32]`) committing strictly to the **decoded field tree** (with exact IEEE-754 float bits):
{\small
$$
\begin{aligned}
\mathrm{TreeHash}(N) &= \mathrm{SHA256}\big(\,
  \text{1.\ } \texttt{"protoarc:v2:message"}, \\
&\quad \text{2.\ } |N.\text{fields}|_{\text{le64}},\;
  \text{3.\ } [(f_{\text{le32}}, \text{tag}_8, \mathrm{enc}(v))]_{f \in \text{asc}}, \\
&\quad \text{4.\ } \mathrm{opt}(\texttt{"protoarc:v2:unknown"}, |U|_{\text{le64}}, U)\big).
\end{aligned}
$$
}
A child `FieldValue::Message` contributes `(0x04, alg, child_hash[32])`, guaranteeing **`Hot`/`Cold` invariance**: replacing any child `Arc` with `Cold(TreeHash)` leaves every ancestor hash identical. Every `bytes` and `string` leaf enters its parent hash by its 32-byte domain-separated SHA-256 (`protoarc:v2:bytes` / `protoarc:v2:string`), so editing a scalar beside a large leaf never re-reads the leaf. Crucially, the hash input contains **no descriptor identity**: two distinct message schemas with identical field numbers and represented values produce the same root. A verifier confirming *"this wall's finish is cedar"* therefore requires the triple `(expected_root, field_path, schema)`.

**What a Field Proof Reveals.** `ProtoArc::prove` emits a self-contained `FieldProof` that `verify_proof` checks bottom-up against the root `TreeHash`. At each level, sibling *messages*, *byte strings*, and *strings* appear in the witness only as 32-byte digests (`ProofValue`), whereas an inline sibling *scalar* appears as its raw value. Four-way message buckets bound both proof size and disclosure to at most three hashes per internal level; by contrast, a proof over an arbitrary flat message discloses neighboring inline scalars---an important boundary for partial-information and redaction workloads.

# 4. `buffa` Interop, `mmap` Slabs, & Decode Safety

**Descriptor-Guided Decoding & Encoding Schemes.** `protoarc` v0.1 depends unconditionally on `buffa` and `buffa-reflect` (0.9.2). `ProtoArc::from_wire` decodes bytes in a single descriptor-guided pass into `BTreeMap`-ordered `ProtoNode`s (dropping implicit-presence defaults and empty lists/maps, merging repeated singular sub-messages, and rejecting unknown fields in map entries), so two wire-reordered encodings of the same message yield the same `TreeHash`. A schemaless `from_wire_raw`/`to_wire_raw` pair handles unknown-only raw round-trips without canonicalizing wire order. Because protobuf wire encoding is not unique, `protoarc` separates pluggable `EncodingScheme`s (`Exact`, an 8-rule `Canonical` fixed-point scheme with exact-bit float handling and opaque `bytes`/`Any.value`, `CosmosAdr027` rejecting maps per ADR-027, and caller-defined schemes) with `check`, `encode`, and `encode_node` over `ProtoNode + MessageDescriptor`.

**Frozen-Leaf `mmap` (`feature = "mmap"`).** Large immutable leaves can be appended into an 8-byte-aligned `SlabBuilder` (little-endian numeric slices) and mapped read-only (`PROT_READ`) as a `SlabPin`. `FrozenLeaf` borrows zero-copy `&[u8]`, `&[f64]`, and `&[u64]` slices, supports `as_buffa_view` for zero-copy `buffa::MessageView<'a>` reads, and converts zero-copy into unified `FieldValue::Bytes(bytes::Bytes)` via `Bytes::from_owner`. (`SlabBuilder::new` unlinks its temp file on Unix; OS-level `F_SEAL_WRITE` sealing is not yet applied.)

**`DecodeOptions`.** Fallible, object-safe `BlockStore` decoding (`PAB3` blocks via `decode_node_block_with`, `from_cold_with`, `hydrate_path_with`) **always** validates counts against remaining buffer length, enforces strictly ascending field numbers and map keys, and rejects nested collections. Recursion depth is configurable via `max_depth` (default `Some(64)`). `DecodeOptions::untrusted()` (default) verifies every loaded block's `TreeHash`; `DecodeOptions::trusted()` skips SHA-256 hashing and constructs nodes with the requested hash directly.

# 5. Preliminary Evaluation & Next Baseline

Table~\ref{tab:bench} summarizes measurements recorded at revision `0e26598` (prior to always-on `buffa` integration).

\begin{table}[t]
\centering
\scriptsize
\setlength{\tabcolsep}{2.5pt}
\resizebox{\columnwidth}{!}{%
\begin{tabular}{@{}llll@{}}
\toprule
\textbf{Experiment (\texttt{0e26598})} & \textbf{Baseline} & \textbf{\texttt{protoarc}} & \textbf{Result} \\
\midrule
Virtual net, 5k frontiers & 4.86\,GiB heap & 63.70\,MiB & \textbf{78.1$\times$ heap} \\
Anvil analog, 1k snaps & Deep clone & Hot COW & \textbf{193.6$\times$ heap} \\
Wide map, 500-edit batch & 78.77\,MiB alloc & 2.45\,MiB (4-ary) & \textbf{32.2$\times$ alloc} \\
Integrated, 256 frontiers & \texttt{std\_compose} & Hot COW & \textbf{$-$112.8\,MiB (3.8\%)} \\
\bottomrule
\end{tabular}%
}
\caption{Standalone sharing vs.\ integrated runtime (`166` $\to$ `226`\,ops/s in the 256-frontier shared-history workload).}
\label{tab:bench}
\end{table}

In isolation, structural sharing cuts live heap by **78.1$\times$** across 5,000 virtual-network frontiers (`4.86 GiB` $\to$ `63.70 MiB`) and **193.6$\times$** on a 1,000-snapshot chain-reorg analog; explicitly constructed 4-ary buckets cut cumulative allocations across a 500-edit wide-map batch from `78.77 MiB` to `2.45 MiB` (**32.2$\times$** fewer allocated bytes).

In the integrated 256-frontier shared-history runtime, however, live heap dropped by only `112.8 MiB` (**3.8%**) while throughput rose from `166` to `226 ops/s`, because retained in-memory posit logs dominated whole-process RAM. Eliminating state-tree duplication only yields end-to-end RAM reduction once posit history is offloaded to disk or cold storage.

**Isolating Field-Level Sharing (Next Baseline).** Deep cloning is a coarse baseline; an application can already obtain cheap branching with a shared root (`Arc<Message>`) that performs **whole-message copy-on-write on first edit**. Comparing whole-message COW against `ProtoArc` on the same building-model workload---measuring first-edit latency and retained heap as studies diverge on a handful of fields---will directly isolate the incremental value of field-level sharing over root-level sharing.
