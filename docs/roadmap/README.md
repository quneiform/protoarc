# ProtoArc Roadmap & Effort Methodology

What a ProtoArc crate or binding package **is** (its code, schemas, and architecture docs) and **when work on it happens** (roadmaps, stories, efforts, and follow-ups) are kept separate. Use these Markdown records in Git from initial proposal through evaluation and handoff.

## Layout

All planning records for ProtoArc live under `docs/roadmap/`:

```text
docs/roadmap/
  README.md                                    # This methodology: layout, lifecycle, principles, citations
  <roadmap>/
    roadmap.md                                 # Ordered steps across work items, bar, gates, open questions
    architecture.md                            # Cross-crate technical architecture & ABI contracts
    build-system-eval.md                       # Toolchain & polyglot build evaluation (when applicable)
    stories/
      <story>/
        story.md                               # Consumer, 1-3 acceptance criteria, INVEST draft (without Small)
        efforts/
          <effort>/
            effort.md                          # Small (or Spike), specs traced, test plan, actual evidence
            brief.md                           # Fresh-agent execution brief & handoff context
            assessment.md                      # Architectural fit, friction, and scheduling decision
  backlog/
    <story>/                                   # Stories not yet ordered on a roadmap
  work-items/
    <work_item>/
      followups.md                             # Open decisions, observed issues, deferred work
      proposed-<step_id>/
        plan.md                                # Proposed task order for an unstarted roadmap step
      E<group>/
        plan.md                                # Active/settled task order once a step enters Do
      E<group>-evaluation.md                   # Group closeout consolidation (not an effort)
  work-facts/
    <at>-<subject>-<phase>-<substatus>.json    # Phase transition log records
```

## Workstreams, 1-Step-Per-Group, and Tentative IDs

Work nests as workstreams:

- **Roadmap (`roadmap.md`):** Orders work across multiple work items, states the single-sentence observable `bar`, lists external `gate`s and true input `depends_on` edges, and names the `principles` and `approvers`.
- **Step -> Group (`1:1`):** Every step in `roadmap.md` maps to **one** group (`E<n>`) inside its `work_item`. While a step has not started, its `group` field in `roadmap.md` stays empty (`group: ""`), and its proposed execution plan lives in `docs/roadmap/work-items/<work_item>/proposed-<step_id>/plan.md`. Multiple steps in the same `work_item` never collapse into a single `E1/plan.md`, and `E1`/`E2` numbers are never pre-assigned in `roadmap.md`.
- **Tentative `E1` placeholder rule:** While records are `proposed` (`status: draft`), `E1` in proposed effort directory names (`E1.0.1-...`) and acceptance/follow-up IDs (`E1.A1`, `E1.F1`) is a tentative placeholder. When a step enters `Do`, it checks open branches and pull requests in its `work_item`, claims the next free group number `E<n>`, moves `proposed-<step_id>/plan.md` to `E<n>/plan.md`, and renames its `E1.*` placeholders to `E<n>.*`. Within a shared `work-items/<work_item>/followups.md`, proposed follow-up rows use sequential `E1.F1`, `E1.F2`, ... numbers across that work item so rows never collide before starting.

## Stories, Efforts, and Spike Separation

- **Delivery stories (`story.md` + `efforts/<effort>/`):** A story is the consumer-visible journey and can span multiple landings; each effort under it is one landing from one write scope. Every story names one `consumer` from:
  - `application-author` — an engineer building a Rust or polyglot application with ProtoArc
  - `binding-author` — an engineer writing or wrapping a language bridge over `protoarc-c`
  - `downstream-crate` — a workspace crate or downstream Rust library consuming schemas or APIs
  - `operator` — an engineer deploying, configuring, or observing running ProtoArc processes
  - `external-implementation` — an independent implementation of the ProtoArc wire, hash, or ABI spec
  - `maintainer` — a reader or maintainer of the codebase
- **1 to 3 acceptance criteria (`E<group>.A1`..`A3`):** Defined in `story.md` and observed through the named `consumer`. A lettered sub-list inside one criterion counts as multiple criteria and should be split or trimmed. Internal regression guards (e.g., `#![forbid(unsafe_code)]`, unchanged bytes, zero `serde` dependencies) belong in an effort's `## Test plan`, not as separate acceptance criteria.
- **Spike vs. delivery separation:** Whenever a delivery step depends on an architectural or toolchain unknown, a dedicated spike step precedes it. A spike step has its own spike story directory (`stories/<spike-story>/story.md` + `efforts/E1.0.1-<spike>/`) separate from its downstream delivery story:
  - Spike `story.md` sets `consumer`, `acceptance` observing the spike's finding/decision, and `invest` framing independence, negotiability, learning value, bound, and decision signal.
  - Spike `effort.md` carries the `spike:` frontmatter block (`question`, `risk`, `signal`, `bound`, `decision`, `keep`) instead of `invest.small`. Its primary deliverable is a recorded finding; prototype code is kept only if the finding warrants and is hardened inside the downstream delivery story.
  - Downstream delivery stories mark spike-dependent choices as `negotiable` and `gate`d on the spike finding.

## Principles (`[invest, spike, zero-copy-style]`)

1. **`invest`:**
   - **Independent:** Depends only on earlier-stage work and explicitly named `gate`s; no hidden prerequisites discovered mid-flight.
   - **Negotiable:** Open design choices are stated explicitly while `proposed` so reviewers can adjust them before settling.
   - **Valuable:** Delivers an observable capability to a named `consumer` (`1-3` acceptance criteria).
   - **Estimable:** States effort estimate and underlying assumptions clearly.
   - **Small:** Answered per effort (`effort.md`), never on `story.md`; fits in one landing with one cohesive `write_scope`.
   - **Testable:** Every acceptance criterion is tied to a concrete command or test in an effort's `## Test plan`.
2. **`spike`:**
   - **Question:** The specific technical unknown to answer.
   - **Risk:** Which downstream plan, step, or ABI boundary depends on the answer.
   - **Signal:** Pre-stated outcomes that select between competing directions before running the spike.
   - **Bound:** Explicit time/scope limit before stopping and reporting.
   - **Decision:** Concrete next step for each outcome (proceed, pivot, or stop).
   - **Keep:** Always keep the finding; keep prototype code only when warranted, landing production code in a delivery effort.
3. **`zero-copy-style`:**
   - **Zero-`serde` & minimal dependencies:** Hand-written streaming scanners/writers over `Bytes` and `Cow<'a, str>`; avoid heavy runtime frameworks (`tokio`, `serde`, `grpc++`) in core crates and keep `--offline` builds intact.
   - **Safety boundaries:** Preserve `#![forbid(unsafe_code)]` in Layer 1 and Layer 2 non-`mmap` crates; isolate `unsafe` strictly inside `protoarc-c` (`#![deny(unsafe_op_in_unsafe_fn)]` + `catch_unwind`) and `protoarc-tree` `mmap`/`mmap-sealed` modules.
   - **Canonicalization & determinism:** Identical semantic inputs across JSON, YAML, TOML, wire, and C-ABI slabs must produce identical `TreeHash` digests under `ProtoArcProfile` (`PARC3`) and `ChunkTreeConfig`.
   - **True zero-copy lending:** Borrow `ProtoarcSlice`, `FrozenLeaf`, `SharedUtf8`, and `FragmentCache` `Bytes` pointers across reads without full-tree hydration; copy only on explicit fallback paths such as `PROTOARC_ERR_NOT_CONTIGUOUS`.

## Approvers

Role-based approval per PDCA level:
- `roadmap: project-owner`
- `group: architecture-reviewer`
- `plan: implementer`
- `effort: implementer`

## Single-Home PDCA Lifecycle

| Phase | Substatuses | Next Phase |
|---|---|---|
| `Plan` | `proposed`, `settled` | `Do` |
| `Do` | `building`, `verifying`, `landing`, `landed` | `Check` |
| `Check` | `evaluating`, `evaluated` | `Act` |
| `Act` | `revising`, `archived` | Next revision's `Plan`, or end |
| Any phase | `abandoned` | End |

**Single-home rule:** Each fact has one authoritative home and is linked—never duplicated—elsewhere:
- `roadmap.md`, `story.md`, `brief.md`, and `assessment.md` carry **no `status` field** in frontmatter and repeat **no `status` line** in body prose.
- `effort.md`, `plan.md`, `followups.md`, and `E<group>-evaluation.md` keep `status: draft | active | closed` until automated `work-facts/` tracking lands.
- Do not copy `bar` into `plan.md` or duplicate acceptance criteria prose inside `plan.md`; `plan.md` owns task order, dependencies, gates, and `write_scope` globs.
- `depends_on` lists only true input dependencies (schemas, ABI symbols, spike findings), never artificial serial edges; list order already expresses run order.
- `gate` lists only external gates or open questions not implied by list order.
- `parallel_with` and `parallel_because` are strictly symmetric: if step A lists step B, step B lists step A with matching justification of disjoint write scopes.

## Tracing Specs & Citations

- **Spec trace (`specs` in `effort.md`):** List each changed spec or crate by exact workspace-relative path (e.g., `docs/roadmap/polyglot/architecture.md`, `crates/protoarc-c/include/protoarc_c.h`) or crate name (`protoarc-codec`). Use one entry per item, with no globs.
- **Citation syntax:**
  - Roadmap step: `roadmap/<roadmap>/<step>` (or bare `<step>` inside that roadmap)
  - Open question: `roadmap/<roadmap>/<question-id>` (or bare `<question-id>` inside that roadmap)
  - Story: `<roadmap>/<story>` (e.g., `polyglot/layer1-yaml-toml-codecs`)
  - Effort: `<roadmap>/<story>/<effort>` (e.g., `polyglot/layer1-yaml-toml-codecs/E1.0.1-yaml-toml-scanners-and-codecs`)
  - Work-item ID (effort, acceptance, or follow-up row): `<work_item>/<id>` (e.g., `codec/E1.F1`, `c-abi/E1.0.1`)
  - Two-segment disambiguation: a second segment starting with `E` followed by a digit (`E1.F1`, `E1.0.1`) denotes a work-item ID; a lowercase kebab-case word denotes a story inside `<roadmap>/<story>`.

## Writing Style

Write in plain, concrete engineering prose: state what was observed or decided, why, and what remains open. Cite exact crates, files, types, and commands verified against the workspace.
