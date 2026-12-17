---
title: "\\textbf{ProtoArc: Verifiable Structural Sharing for Versioned Protocol Buffers}"
date: "\\small December 2026"
documentclass: article
classoption:
  - twocolumn
  - 10pt
geometry:
  - margin=0.60in
  - columnsep=0.22in
header-includes:
  - \usepackage[T1]{fontenc}
  - \usepackage{lmodern}
  - \usepackage{microtype}
  - \usepackage{booktabs}
  - \usepackage{graphicx}
  - \usepackage{amsmath,amssymb}
  - \usepackage{xcolor}
  - \usepackage[font=small,labelfont=bf,skip=2.5pt]{caption}
  - \usepackage{tikz}
  - \usetikzlibrary{positioning,arrows.meta,calc}
  - \AtBeginDocument{\author{Brian Retford\\{\normalsize Quneiform / Studio81}\\[3pt]{\footnotesize\textcolor{black!50}{Gemini (Google DeepMind)\enspace\textbullet\enspace ChatGPT (OpenAI)}}}}
  - \makeatletter
  - \renewcommand\section{\@startsection{section}{1}{\z@}{-1.45ex \@plus -0.3ex \@minus -0.15ex}{0.45ex \@plus 0.1ex}{\normalfont\normalsize\bfseries}}
  - \renewcommand\subsection{\@startsection{subsection}{2}{\z@}{-1.05ex \@plus -0.2ex \@minus -0.1ex}{0.3ex \@plus 0.1ex}{\normalfont\small\bfseries}}
  - \makeatother
  - \setcounter{topnumber}{2}
  - \setcounter{dbltopnumber}{1}
  - \renewcommand{\topfraction}{0.88}
  - \renewcommand{\dbltopfraction}{0.88}
  - \renewcommand{\textfraction}{0.10}
  - \renewcommand{\floatpagefraction}{0.80}
  - \setlength{\textfloatsep}{6pt plus 1.5pt minus 1.5pt}
  - \setlength{\dbltextfloatsep}{6pt plus 1.5pt minus 1.5pt}
  - \setlength{\intextsep}{6pt plus 1.5pt minus 1.5pt}
  - \setlength{\parskip}{0.6pt}
  - \setlength{\parindent}{0.85em}
  - \sloppy
abstract: |
  Conventional wisdom assumes that breaking a Protocol Buffer into an immutable, content-addressed Merkle field tree is far too expensive for hot runtime paths. We show the opposite: verifiable structural sharing is dramatically cheaper than expected---and once structured state is retained, forked, or selectively read, it beats unauthenticated flat codecs and directly improves existing systems. Across five-process alternating-order evaluations, lazy zero-copy views match raw \texttt{buffa} on one-shot reads (0.17 $\mu$s on 180 B, 6.58 $\mu$s on 256 KB), while retaining 256 versions of a 256 KB record cuts live heap by 115$\times$ (66.3 MiB to 591 KiB) and fork latency by 12$\times$ (1.03 $\mu$s vs.\ 12.3 $\mu$s)---with even eager SHA-256 commits (8.75 $\mu$s) outperforming unauthenticated cloning. Composing ProtoArc with AWS Cedar cuts speculative authorization latency by 1.46$\times$ and allocation churn by 5.8$\times$; composing it beneath Commonware QMDB cuts block commit latency by 4.5$\times$, retained heap by 73$\times$, and written bytes by 20.4$\times$ as record size grows. We also characterize the exact boundaries where flat codecs still win: uniform random edits exceeding 12--20\% of a record and wide reads over already-resident memory.
---

\suppressfloats[t]

# 1. Introduction

Protocol Buffer libraries such as `prost` [1] and zero-copy view decoders such as `buffa` [2] optimize stateless wire serialization: decode one message, inspect or mutate it, and discard it. Modern stateful services---autonomous agent runtimes, speculative execution engines, policy-enforcing gateways, and authenticated databases---invert that access pattern. They retain multiple versions or speculative branches of large structured records and expose differently authorized slices to downstream consumers.

Under flat codecs, retaining $V$ versions or serving partial views scales with **total message size $O(|M|)$** rather than **change or disclosure size $O(|\Delta|)$**. Engineers routinely avoid persistent Merkle trees on hot paths out of fear that pointer chasing, reference counting, and cryptographic hashing will dwarf flat-struct performance.

We present `protoarc` (commitment format v3), a synchronous Rust library that represents a Protocol Buffer message as a lazy wire buffer that promotes on first write into an immutable, content-addressed field tree. Our central finding is that **verifiable structural sharing is far cheaper than expected and directly improves existing systems**:

- **Zero read-only penalty:** `LazyProtoArc` keeps incoming messages as raw wire bytes and serves zero-copy `buffa` views (0.17 $\mu$s on 180 B, 6.58 $\mu$s on 256 KB, 0 KiB heap), promoting to a tree only when a write occurs.
- **Faster than unauthenticated cloning:** Retaining 256 versions of a 256 KB record takes 1.03 $\mu$s per version and 591 KiB heap deferred (**12$\times$ faster, 115$\times$ smaller** than `prost`/`buffa`), and even eager SHA-256 (8.75 $\mu$s) beats unauthenticated `.clone()` (12.3 $\mu$s).
- **Improves real downstream systems:** Replacing deep clones with `ProtoArc::fork` speeds up indexed AWS Cedar authorization by **1.46$\times$** while cutting allocation churn **5.8$\times$**; composing `ProtoArc` beneath Commonware QMDB keeps block commits flat at 173--183 $\mu$s as record size grows 6$\times$ (**4.5$\times$ faster, 73$\times$ less heap, 20.4$\times$ fewer bytes written**).
- **Clear, measured boundaries:** Under uniform random edits across a 64-section record, deferred `ProtoArc` crosses flat cloning past the $\sqrt{N}=8$ birthday-paradox threshold (12--20% density), and reading $>10\%$ of a record already resident in RAM remains faster via a zero-copy `buffa` view.

\begin{figure}[t]
\centering
\begin{tikzpicture}[
  node distance=3.6mm and 5.2mm,
  box/.style={draw=black!75, rounded corners=2pt, font=\scriptsize, inner sep=2.3pt, align=center},
  shared/.style={draw=teal!70!black, fill=teal!6, rounded corners=2pt, font=\scriptsize, inner sep=2.3pt, align=center},
  hot/.style={-{Stealth[length=3.8pt]}, semithick},
  cold/.style={-{Stealth[length=3.8pt]}, dashed, semithick}
]
  \node[box] (r1) {\textbf{Branch $A$}\\root $h_A$};
  \node[box, right=9.5mm of r1] (r2) {\textbf{Branch $B$}\\root $h_B$};
  \node[box, below left=6mm and -4mm of r1] (w1) {Subtree $\alpha$\\(prior path)};
  \node[shared, below=6.2mm of $(r1)!0.5!(r2)$] (sh) {\textbf{Shared Subtrees}\\(\texttt{Arc}, digest $h_S$)};
  \node[box, below right=6mm and -4mm of r2] (w2) {Subtree $\beta$\\(mutated path)};
  \draw[hot] (r1) -- (w1);
  \draw[hot] (r1) -- node[left, font=\tiny] {Hot} (sh);
  \draw[cold] (r2) -- node[right, font=\tiny] {Cold($h_S$)} (sh);
  \draw[hot] (r2) -- (w2);
\end{tikzpicture}
\caption{Divergent branches share unchanged subtrees by \texttt{Arc}. Dehydrating a resident subtree to its digest \texttt{Cold($h_S$)} leaves ancestor v3 commitments bit-for-bit invariant.}
\label{fig:cow}
\end{figure}

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig1_versions.pdf}
\caption{Retained heap across $V=1\text{--}256$ versions of a 256\,KB record (5-process medians). Structural sharing cuts retained memory by 115$\times$ deferred and 61$\times$ with eager SHA-256.}
\label{fig:hero}
\end{figure}

# 2. How ProtoArc Works

`protoarc` separates three concerns that monolithic codecs conflate: a message's *logical Protobuf value* (canonical wire bytes interoperable with `prost` and `buffa`), its *commitment profile* (`PARC3`, fixing how values hash to digests), and its *physical memory layout* (which can evolve without changing any root).

**Lazy wire ingest and promote-on-write.** A `LazyProtoArc` wraps raw wire bytes (`Bytes`, $O(1)$ clone) without allocating a tree. Read-only callers borrow a zero-copy `buffa::MessageView` directly from the retained buffer, and tree-free `root_hash_sha256` computes canonical v3 digests in one streaming pass over wire bytes. On the first write, `fork_compiled` promotes the buffer into an immutable `ProtoArc` field tree; every subsequent fork shares untouched subtrees in $O(1)$ via `Arc` (Listing 1).

\begin{figure}[t]
\centering
\fbox{\parbox{0.96\columnwidth}{\scriptsize\ttfamily
\textbf{// 1. Zero-copy read path (0\,B heap; matches raw buffa)}\\
let mut msg = LazyProtoArc::from\_wire\_bytes(wire);\\
\{\\
\ \ let v = msg.decode\_view::<PatientRecordView>()?.unwrap();\\
\ \ if v.version == expected \{ return Ok(()); \}\\
\}\\[1.5pt]
\textbf{// 2. Promote on first write; fork 64 speculative branches}\\
let mut best = None;\\
for diff in candidates \{\\
\ \ let branch = msg.fork\_compiled(\&schema, \&diff)?;\\
\ \ if score(\&branch) > best\_score \{ best = Some(branch); \}\\
\}\\[1.5pt]
\textbf{// 3. Pay SHA-256 only once, for the winning branch}\\
let root = best.unwrap().as\_arc().unwrap().root\_hash(\&sha)?;
}}
\vspace{2pt}
\noindent{\small\textbf{Listing 1:} Real \texttt{protoarc} crossover lifecycle: read-only paths stay on zero-copy \texttt{buffa} views; mutations promote once and share subtrees; hashing defers until commitment.}
\end{figure}

**Immutable field trees and Hot/Cold invariance.** Each `ProtoNode` holds fields sorted by Protobuf field number, preserves unknown wire tags, distinguishes explicit presence from omission [5], and caches computed `TreeHash` digests lazily in an algorithm-indexed `OnceLock`. Repeated fields exceeding 16 elements automatically promote to a 4-ary Merkle list (leaf width 16), bounding updates to $O(\log_4 N)$. Child references are either resident (`Hot(Arc)`) or content-addressed digests (`Cold(TreeHash)`) backed by a `BlockStore`. Because every child enters its parent's canonical hash body solely via its `(alg_id, 32B digest)` pair, dehydrating `Hot` to `Cold` leaves every ancestor digest bit-for-bit identical (Figure \ref{fig:cow}).

**Two redaction modes.** Selective disclosure faces a direct trade-off: `RedactionMode::None` omits unselected fields so mutations to hidden paths leave a consumer's projected view digest unchanged (enabling visibility-scoped caching), whereas `RedactionMode::PlainHash` replaces omitted fields with value-digest stubs so the redacted tree preserves the exact unredacted root for third-party verification.

# 3. Core Costs & Random-Edit Crossovers

**Methodology.** All results come from our clean-room, alternating-order benchmark suite (`bench/protoarc-eval`), compiled in release mode (`rustc 1.100.0`) on an Apple M4 Max (ARMv8 SHA2). Each measurement executes an untimed warmup round followed by 16 alternating-order rounds across **5 independent OS processes** (6 rounds for QMDB); we report the median of process medians and plot `[min..max]` ranges. Before timing, every experiment asserts strict cross-backend canonical Protobuf wire and v3 SHA-256/BLAKE3 root parity. Heap deltas are recorded by a thin `GlobalAlloc` meter counting exact requested bytes.

\begin{table}[t]
\centering
\caption{Single-shot reads (Exp 1a) and $V=256$ retained versions of a 256\,KB record under precomputed 3-field nested edits (Exp 1b; 5-process medians).}
\label{tab:core}
\scriptsize
\setlength{\tabcolsep}{2.8pt}
\begin{tabular}{@{}lrrrr@{}}
\toprule
\textbf{Arm} & \textbf{180\,B} & \textbf{256\,KB} & \textbf{$V{=}256$ Fork} & \textbf{$V{=}256$ Heap} \\
\midrule
\texttt{buffa} (View / Clone) & 0.169\,$\mu$s & 6.55\,$\mu$s & 12.24\,$\mu$s & 67.3\,MiB \\
\texttt{prost} (Dec / Clone) & 0.403\,$\mu$s & 27.05\,$\mu$s & 12.30\,$\mu$s & 66.3\,MiB \\
Root-COW (\texttt{Arc<Msg>}) & --- & --- & 12.08\,$\mu$s & 66.3\,MiB \\
\textbf{LazyProtoArc (View)} & \textbf{0.173\,$\mu$s} & \textbf{6.58\,$\mu$s} & --- & \textbf{0.0\,KiB} \\
\textbf{ProtoArc (Deferred)} & 1.379\,$\mu$s & 52.37\,$\mu$s & \textbf{1.03\,$\mu$s} & \textbf{591\,KiB} \\
\textbf{ProtoArc (SHA-256)} & --- & --- & \textbf{8.75\,$\mu$s} & \textbf{1.09\,MiB} \\
\bottomrule
\end{tabular}
\end{table}

**Single-shot reads vs. retained history.** Table \ref{tab:core} and Figure \ref{fig:hero} show that `LazyProtoArc` eliminates the read-only penalty completely (0.173 vs.\ 0.169 $\mu$s on 180 B; 6.58 vs.\ 6.55 $\mu$s on 256 KB; 0 KiB heap). Once versions are retained, structural sharing dominates: across 256 versions of a 256 KB longitudinal clinical record [3], deferred `ProtoArc` forks take 1.03 $\mu$s and 591 KiB total (**12$\times$ faster, 115$\times$ less heap** than `prost`/`buffa`), and even **eager SHA-256 on every version** (8.75 $\mu$s, 1.09 MiB) is **1.4$\times$ faster and 61$\times$ smaller** than unauthenticated cloning. Whole-message `Arc::make_mut` provides no benefit because every version mutates the record.

**Where is the real crossover? Uniform random edits.** To avoid synthetic prefix locality, Figure \ref{fig:density} sweeps $k \in \{1, 2, 4, 8, 16, 32, 48, 64\}$ uniform random edits per version drawn with replacement across all 64 sections ($V=16$), hitting the birthday-paradox regime at $\sqrt{64}=8$. Three crisp crossovers emerge:

1. *Eager SHA-256 vs.\ deep cloning:* `PARC3` v2 (`Radix16V1`, Appendix A) with SHA-256 (4.35--9.46 $\mu$s) beats unauthenticated `prost`/`buffa` cloning (10.4--10.6 $\mu$s) up to $k=4$ random edits ($\approx 6\%$ of the corpus), crossing between $k=4$ and $k=8$.
2. *Deferred `ProtoArc` vs.\ deep cloning:* `v2` deferred (1.25--6.86 $\mu$s) beats cloning past the $\sqrt{N}=8$ birthday-paradox threshold, crossing between $k=8$ (12.5%) and $k=16$ (13.10 vs.\ 10.5--11.3 $\mu$s).
3. *Profile v2 vs.\ Profile v1:* `v2` (`Radix16V1`) outperforms `v1` (`Inline`) by up to **3.7$\times$** at $k=1\text{--}8$, then crosses `v1` at $k \approx 12\text{--}16$ where uniform random edits saturate the 16 level-0 radix buckets ($16(1 - (15/16)^{16}) \approx 10.3$ buckets rebuilt per fork). On retained heap, `ProtoArc` never crosses: it stays **88$\times$ smaller at $k=1$**, **15$\times$ at $k=8$**, and **2.7$\times$ at $k=64$**.

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig2_random_crossover.pdf}
\caption{Uniform random-edit crossover across 64 sections (256\,KB, $V=16$, 5-process medians $\pm$ range). Deferred \texttt{ProtoArc} beats cloning past $\sqrt{N}=8$ and crosses between $k=8$ and $k=16$; retained heap stays 2.7--88$\times$ smaller throughout.}
\label{fig:density}
\end{figure}

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig3_speculative64.pdf}
\caption{64 speculative branches off a committed 256\,KB base. Deferring SHA-256 until only the winning branch commits yields a 12.0$\times$ speedup on scalar edits and 2.5$\times$ on nested section edits.}
\label{fig:spec}
\end{figure}

**Deferred hashing in speculative search.** When a runtime explores 64 candidate transitions and commits only one winner (Figure \ref{fig:spec}), deferring `root_hash` avoids hashing the 63 discarded branches: total latency drops from 457.8 $\mu$s to 38.0 $\mu$s (**12.0$\times$ faster**, 89 KiB heap) on scalar edits, and from 758.4 $\mu$s to 302.4 $\mu$s (**2.5$\times$ faster**, 526 KiB) on nested section edits---outperforming 64 unauthenticated `prost` clones (745--784 $\mu$s, 16.6 MiB) on both.

# 4. Selective Cold Disclosure

Figure \ref{fig:cold} evaluates reading an authorized fraction $f \in \{1\%, 5\%, 10\%, 25\%, 50\%, 100\%\}$ of a cold-stored 256 KB, 100-section record into byte-identical serialized Protobuf output (0-byte discrepancy verified at every point). Crucially, both byte counters and timers include `ProtoArc::from_cold` (fetching and decoding the 4.4 KB `PARC3` v1 root block).

At 1% visibility (1,970 B disclosed), `ProtoArc` fetches 6,754 B (3.43$\times$ read amplification) versus 255,001 B (129$\times$) for full-record decoding---**37.8$\times$ less storage traffic** (**17.2$\times$** less at 5%, **10.2$\times$** less at 10%, **4.6$\times$** less at 25%).

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig4_selective_cold.pdf}
\caption{Root-inclusive cold read amplification on a 256\,KB, 100-section record (0-byte wire discrepancy). Skipping hidden subtrees cuts fetched bytes by 37.8$\times$ at 1\% visibility.}
\label{fig:cold}
\end{figure}

**Honest in-RAM CPU boundary.** Because our block store is an in-memory `HashMap` (0 ns I/O), our CPU timing reflects pure block-reassembly cost without storage or network latency. At 1% visibility, verified `ProtoArc` hydration (26.0 $\mu$s) still beats `prost` full decode-and-redact (36.7 $\mu$s) and ties at 5% (37.7 vs.\ 37.6 $\mu$s), but lags an L2-resident zero-copy `buffa` view (11.5--12.5 $\mu$s). At 100% visibility, reassembling 804 small per-node blocks in RAM costs 393 $\mu$s (274 $\mu$s trusted) versus 44--50 $\mu$s over a contiguous wire buffer. Selective hydration pays off over real I/O tiers or narrow visibility slices; callers needing 100% of an already-resident record should serve raw wire bytes directly.

# 5. Improving Existing Systems

**Speculative authorization with AWS Cedar.** Admitting untrusted edits often requires materializing a speculative post-state before running authorization rules so rejected edits leave canonical state untouched. Figure \ref{fig:cedar} benchmarks `cedar-policy` 4.16.0 [4] over a 256 KB record with 64 guarded clinical sections (64 edits, 32 allowed / 32 refused, 100% verdict parity verified across all arms; all `PolicySet`s pre-parsed and cached outside the timed loop; candidate drops occur symmetrically after timing). Hydrating the full record into Cedar `Entities` costs 259.1 $\mu$s per edit (72.7 MiB churn). Optimizing the flat baseline with minimal entities and pre-indexed policy buckets drops latency to 24.6 $\mu$s (16.6 MiB live, 18.3 MiB churn). Swapping `prost::clone` for `ProtoArc::fork` on that *already-optimized* Cedar baseline cuts decision latency further to **16.9 $\mu$s** (**1.46$\times$ faster**), reduces retained memory **37.7$\times$** (450 KiB), and cuts allocation churn **5.8$\times$** (3.1 MiB).

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig5_cedar.pdf}
\caption{Speculative AWS Cedar 4.16.0 authorization (256\,KB, 64 guarded sections, cached policies). Replacing deep clones with \texttt{ProtoArc::fork} improves even the strongest indexed baseline by 1.46$\times$ latency and 5.8$\times$ churn.}
\label{fig:cedar}
\end{figure}

**Authenticated storage with Commonware QMDB.** Authenticated databases such as Commonware QMDB (`2026.11.0`) authenticate flat key-value logs efficiently, but storing whole serialized Protobuf records forces every small field edit to rewrite and re-hash the entire blob. Figure \ref{fig:qmdb} evaluates 16 concurrent candidate blocks, each applying 8 distinct 2-field edits across **64 truly distinct** structured records (unique narratives, binary attachments, encounters, and observations---zero cross-record deduplication) as actual wire size grows from 11.2 to 65.1 KiB.

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig6_qmdb.pdf}
\caption{Composing \texttt{ProtoArc} beneath Commonware QMDB (\texttt{fixed::Db} indexing 32\,B roots) vs.\ flat \texttt{variable::Db} across 64 truly distinct records (5-process medians $\pm$ range). Update cost becomes independent of unchanged payload size.}
\label{fig:qmdb}
\end{figure}

Composing `ProtoArc` beneath `QMDB fixed::Db` (indexing 32-byte `TreeHash` roots while writing only modified `PA3M` blocks) keeps block commit latency **nearly flat** (173 $\to$ 176 $\to$ 183 $\mu$s), retained heap flat (484--626 KiB), and total written bytes flat at **25.5 KiB/block** (including 64 B per `fixed::Db` key+digest index entry). Meanwhile, `QMDB variable::Db` with `prost` or `buffa` scales linearly to **821--829 $\mu$s**, **34.7 MiB** heap, and **521.4 KiB/block** written. At 65.1 KiB, composition improves QMDB by **4.5$\times$ latency, 73$\times$ retained memory, and 20.4$\times$ fewer written bytes** without replacing the storage engine.

# 6. Same Commitment, Faster Physical Layout

Separating commitment rules from physical layout allows major optimizations without breaking existing roots or proofs. In our standalone 16-way radix `MerkleMap`, each branch originally retained both a general `ProtoNode` and a separate child table. Replacing that duplication with a 16-bit occupancy bitmap, dense child pointers, and single-pass routing-digest sorting keeps the wire encoding, routing function, and proof verifier completely unchanged.

In an independent paired binary compiling both layouts side-by-side (`paper/compact-map/`, 5 OS processes $\times$ 32 alternating rounds over 64 retained forks of a 1,024-key map), both layouts agreed bit-for-bit on SHA-256 and BLAKE3 roots, inclusion proofs, absence proofs, and deletion witnesses across 576 edits while cutting retained heap by **86.7%** and fork latency by **40.3%** (Table \ref{tab:compact}). Appendix A demonstrates the complementary axis: explicitly evolving the commitment rule itself via versioned profiles.

\begin{table}[t]
\centering
\caption{Paired physical-layout experiment (\texttt{paper/compact-map/}, 64 forks of 1,024 keys, 5-process medians). Both layouts emit bit-for-bit identical SHA-256 and BLAKE3 roots and proofs.}
\label{tab:compact}
\scriptsize
\setlength{\tabcolsep}{3.5pt}
\begin{tabular}{@{}lrrr@{}}
\toprule
\textbf{Edits / sched.} & \textbf{Orig ($\mu$s)} & \textbf{Cmp ($\mu$s)} & \textbf{Heap (Orig / Cmp)} \\
\midrule
1 / SHA-256 & 3.953 & \textbf{2.226} & 524 / \textbf{71\,KiB} \\
1 / deferred & 1.371 & \textbf{0.266} & 524 / \textbf{71\,KiB} \\
8 / SHA-256 & 20.580 & \textbf{12.277} & 2,885 / \textbf{384\,KiB} \\
8 / deferred & 8.323 & \textbf{2.610} & 2,885 / \textbf{384\,KiB} \\
\bottomrule
\end{tabular}
\end{table}

# 7. Boundaries, Security & Related Work

**When simpler flat codecs win.** Our measurements identify three concrete boundaries where flat buffers or zero-copy `buffa` views remain superior: (1) *dense random rewrites* touching $>12\text{--}20\%$ of a record per version (deferred) or $>6\%$ (eager SHA-256), where flat cloning wins latency even though `ProtoArc` still saves heap; (2) *wide reads ($>10\text{--}100\%$) over already-resident RAM*, where scanning one contiguous wire buffer avoids per-node block reassembly; and (3) *durable disk I/O and WAN latency*, which remain unmeasured here (our QMDB and cold-store benchmarks run in-memory / deterministic storage).

**Scoped security boundaries.** `protoarc` provides cryptographic commitment and selective projection, not general side-channel freedom. Four channels remain outside the representation layer: (1) shared-resource timing and cache eviction contention; (2) authorized payload length and list cardinality; (3) global-root `FieldProof` witnesses (`None` exposes inline sibling scalars; unsalted `PlainHash` stubs over low-entropy scalars require salted commitments); and (4) cumulative inference across sequential authorized queries.

**Related work.** Zero-copy wire formats (`Cap'n Proto` [6], `FlatBuffers`, `buffa` [2]) optimize single-version wire reading; `protoarc` builds directly atop `buffa` to add multi-version structural sharing and selective cold hydration. Unlike untyped Prolly trees [7], `protoarc` commits directly to typed Protobuf Edition 2023 schemas [5]. Raw CSVs (`paper/data/run-{1..5}.csv`, `paper/compact-map/run-{1..5}.csv`), plotting scripts (`paper/plot_figures.py`), and a standalone micro-reproduction suite (`bench/reproduction/`) ship in the public repository.

# 8. Conclusion

Verifiable structural sharing over Protocol Buffers is far cheaper than conventional wisdom assumes. By keeping read-only paths on zero-copy `buffa` views (`LazyProtoArc`), promoting on first write, and deferring hashing until commitment, `protoarc` matches flat codecs on one-shot reads, beats unauthenticated cloning by an order of magnitude on retained versions, and directly accelerates existing systems such as AWS Cedar and Commonware QMDB---while exposing clear, measurable crossovers where flat wire buffers remain the right choice.

# References

\begin{scriptsize}
\setlength{\parskip}{0.5pt}
\noindent [1] Tokio Contributors. \emph{prost: A Protocol Buffers implementation for Rust}, v0.14, 2025.
[2] Anthropic. \emph{buffa: Pure-Rust Protocol Buffers with zero-copy views}, v0.9.2, 2026.
[3] J.\ Walonoski et al. ``Synthea: Synthetic patient and electronic health care record generation,'' \emph{JAMIA}, 25(3):230--238, 2018; Google \emph{HL7 FHIR Protocol Buffers}.
[4] J.\ W.\ Cutler et al. ``Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization,'' \emph{OOPSLA}, 2024 (\texttt{cedar-policy} v4.16.0).
[5] Google. \emph{Protocol Buffers Edition 2023 Specification: Explicit Field Presence}, 2023.
[6] K.\ Varda. \emph{Cap'n Proto: Infinitely Fast Data Interchange}, 2014.
[7] DoltHub / Noms Authors. \emph{Prolly Trees: Probabilistic B-Trees for Content-Addressed Storage}, 2016.
\end{scriptsize}

\clearpage

\twocolumn[{
\noindent{\large\bfseries Appendix A: Commitment Profiles (\texttt{PARC3} v1 $\to$ v2)}
\vspace{6pt}
\begin{center}
\begin{tikzpicture}[
  node distance=3.4mm and 4.2mm,
  dirty/.style={draw=red!75!black, fill=red!8, rounded corners=2pt, font=\scriptsize, inner sep=2.4pt, align=center, semithick},
  shared/.style={draw=teal!65!black, fill=teal!7, rounded corners=2pt, font=\scriptsize, inner sep=2.4pt, align=center},
  arr/.style={-{Stealth[length=3.6pt]}, semithick}
]
  % Left Panel: PARC3 v1
  \node[dirty] (v1root) {\textbf{Root Node} (copied + rehashed)\\\texttt{block\_height=1000}\\\texttt{0x0F map[256]}: \textbf{all 256 entries}\\\textbf{cloned \& rehashed ($\approx$20 KiB)}};
  \node[dirty, below left=5.2mm and -3mm of v1root] (v1a1) {\texttt{Acc[0x0001]}\\(copied + rehashed)};
  \node[shared, below right=5.2mm and -3mm of v1root] (v1rest) {\texttt{Acc[0x0002..0x0100]}\\(255 subtrees shared)};
  \draw[arr, red!75!black] (v1root) -- (v1a1);
  \draw[arr, teal!65!black] (v1root) -- (v1rest);
  \node[above=2.0mm of v1root, font=\footnotesize\bfseries] {(a) \texttt{PARC3} v1 (\texttt{Inline}, \texttt{0x0F}) --- $O(N)$ rehash};

  % Right Panel: PARC3 v2
  \node[dirty, right=28mm of v1root] (v2root) {\textbf{Root Node} (copied + rehashed)\\\texttt{block\_height=1000}\\\texttt{0x12 MapCollection(256, root)} (34\,B)};
  \node[dirty, below=4.8mm of v2root] (v2b0) {\textbf{Radix Bucket L0} (16-way)\\1 slot updated, 15 shared};
  \node[dirty, below left=4.8mm and 2mm of v2b0] (v2b1) {\textbf{Bucket L1 $\to$ Leaf}\\\texttt{0x0001} $\to$ \texttt{Acc[0x0001]}};
  \node[shared, below right=4.8mm and 2mm of v2b0] (v2s) {\textbf{15/16 Sibling Buckets}\\shared by \texttt{Arc} (0 copy, 0 hash)};
  \draw[arr, red!75!black] (v2root) -- (v2b0);
  \draw[arr, red!75!black] (v2b0) -- (v2b1);
  \draw[arr, teal!65!black] (v2b0) -- (v2s);
  \node[above=2.0mm of v2root, font=\footnotesize\bfseries] {(b) \texttt{PARC3} v2 (\texttt{Radix16V1}, \texttt{0x12}) --- $O(\log_{16} N)$};
\end{tikzpicture}
\par\vspace{3pt}
\begin{minipage}{0.96\textwidth}
\small\textbf{Figure 8: Running Example (\texttt{ChainState}, 256 accounts, identical 1-account edit):} Red nodes are copied and rehashed; green nodes are shared in $O(1)$ via \texttt{Arc}. Both profiles emit byte-identical canonical Protobuf wire payloads.
\end{minipage}
\end{center}
\vspace{6pt}
}]

Commitment format v3 separates a record's *logical Protobuf value* from its *commitment profile* (`PARC3` / `PATD`). Lazy construction (`LazyProtoArc`) and deferred hashing are *not* profile switches: they are in-memory execution choices that yield bit-for-bit identical digests under any profile. A profile switches only normative rules that determine digest bytes---hash algorithms, redaction mode, chunking thresholds, and map commitment scheme. We trace one running example throughout: a 256-account `ChainState` (`block_height = 1000`, `accounts = {"0x0001": Acc1, ..., "0x0100": Acc256}`) subjected to an identical 1-account balance update or sibling-scalar `block_height` update.

**1. What does `PARC3` v1 represent?** Under `PARC3` v1 (`MapScheme::Inline`, the v0.3 default), every `map<K, V>` field is serialized inline (`0x0F`) inside its parent `ProtoNode` body as a canonically sorted list of `(key, value_or_digest)` entries. For small, frequently read maps ($\le 16$ headers or tags), inline encoding is minimal and fast: point lookups need one `BTreeMap::get` with zero extra `Arc` hops, and committing the parent takes one hash pass over a contiguous buffer.

**2. Where does v1 break down?** Inline maps fail to isolate untouched entries from mutations. In our 256-account `ChainState`, updating `accounts["0x0001"]` shares the 255 untouched `AccountState` subtrees by `Arc`, yet the root must clone the 256-entry map and re-hash all 256 `(address, 32 B digest)` pairs ($\approx 20$ KiB) on every fork ($O(N)$ time and heap). Worse, even a sibling-scalar edit to `block_height` that touches *zero* accounts re-hashes all 256 inline map entries (28.81 $\mu$s under SHA-256).

**3. What does `PARC3` v2 represent differently?** `PARC3` v2 (`PATD` v3 for single-algorithm cold descriptors and the C ABI) adds `MapScheme::Radix16V1 { threshold: 16 }`. Maps with $\le 16$ entries remain inline (`0x0F`); maps exceeding `threshold` promote to an independently committed 16-way radix `MerkleMap` referenced in the parent body by a 34-byte `0x12 || varint(len) || root[32]` entry under the dedicated domain tag `protoarc:v3:map:radix16:v1`. Figure 8 contrasts the exact nodes copied and rehashed for the identical 1-account edit under both profiles.

\begin{table}[t]
\centering
\caption{Exp 6 (\texttt{ChainState}, 256 accounts, 5-process medians): \texttt{PARC3} v1 (\texttt{Inline}) vs.\ \texttt{PARC3} v2 (\texttt{Radix16V1}), verified for 0-byte canonical Protobuf wire parity.}
\label{tab:v1v2}
\scriptsize
\setlength{\tabcolsep}{3.0pt}
\begin{tabular}{@{}lrrr@{}}
\toprule
\textbf{Operation (64 forks)} & \textbf{v1 Inline} & \textbf{v2 Radix16} & \textbf{v2 Effect} \\
\midrule
Sibling scalar (SHA-256) & 28.81\,$\mu$s & \textbf{0.68\,$\mu$s} & \textbf{42.4$\times$ faster} \\
1-acct fork (SHA-256) & 43.78\,$\mu$s & \textbf{4.22\,$\mu$s} & \textbf{10.4$\times$ faster} \\
1-acct fork (deferred) & 13.58\,$\mu$s & \textbf{1.05\,$\mu$s} & \textbf{12.9$\times$ faster} \\
1-acct heap (64 forks) & 1,916\,KiB & \textbf{158\,KiB} & \textbf{12.1$\times$ smaller} \\
8-acct fork (SHA-256) & 52.70\,$\mu$s & \textbf{20.53\,$\mu$s} & \textbf{2.57$\times$ faster} \\
8-acct heap (64 forks) & 2,259\,KiB & \textbf{734\,KiB} & \textbf{3.08$\times$ smaller} \\
\midrule
Point \texttt{get} lookup & \textbf{0.058\,$\mu$s} & 0.126\,$\mu$s & $+68$\,ns \\
Full \texttt{to\_wire} (113\,KiB) & \textbf{116.6\,$\mu$s} & 138.2\,$\mu$s & $+18.5\%$ \\
\bottomrule
\end{tabular}
\end{table}

**4. Why these design choices?**

- *Radix width 16 \& threshold 16:* Width 16 keeps a 256-entry map at depth 2 (64K at depth 4) while fitting a `u16` occupancy mask in one cache line; `threshold = 16` matches v3's list threshold so small maps avoid indirection.
- *SHA-256 routing decoupled from commitment hashing:* `Radix16V1` fixes key-nibble routing to SHA-256, decoupling trie topology from the commitment hasher so one physical `MerkleMap` produces and verifies both SHA-256 and BLAKE3 roots and proofs.
- *Canonical collapse \& reader enforcement:* Single-entry subtrees collapse to a leaf, and profile-aware decoding rejects any 17-entry inline map (`0x0F`) or 16-entry `MapCollection` (`0x12`) under `threshold = 16`, guaranteeing a unique canonical root regardless of insertion order, deletion, or threshold oscillation.
- *Read/write tradeoffs:* As Table \ref{tab:v1v2} measures directly, promoted maps add +68 ns to point lookups (0.058 $\to$ 0.126 $\mu$s) and +18.5% to full wire encoding (116.6 $\to$ 138.2 $\mu$s) in exchange for **42.4$\times$** faster sibling-scalar updates and **10.4$\times$** faster / **12.1$\times$** smaller 1-account forks.

**5. What does a profile buy us?** Explicit profiles separate *physical optimization* (Section 6: Original $\to$ compact `MerkleMap`, logical value preserved, commitment preserved, physical layout changed) from *commitment evolution* (`PARC3` v1 $\to$ v2: logical value preserved with 0-byte wire discrepancy, commitment and layout changed). External protocols can pin either the algorithm set alone (`algorithm_set_digest`, invariant across v1 and v2) or the full configuration (`full_profile_digest`), enabling reproducible migration without invalidating historical v1 data.
