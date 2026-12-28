# Pure-ProtoArc MCP Server Example

A self-contained stdio Model Context Protocol (MCP) server built strictly on ProtoArc — no `serde_json`, no async runtime, no hand-written JSON Schemas, and no external state engine.

## What It Demonstrates

- **Disclosure-filtered schema discovery:** Tool input schemas and descriptions for `tools/list` are derived at startup from `proto/mcp_notes.proto` (compiled with `Build::include_source_info(true)`) using `protoarc::wire_codec::json_schema` and `SourceComments`. Fields withheld from the session's authorized disclosure plane are filtered out of emitted schemas automatically.
- **Bipartite representation indexing:** Incoming raw JSON tool arguments are sliced verbatim from the request buffer (`json_object_member_span`), interned once in a storage-backed `RepArena`, and linked to both their schemaless `CrepKind::JsonValue` identity and their typed `CrepKind::ProtoMessage` identity.
- **Atomic Cuts, structural verification, and crash-safe recovery:** `put_record` forks state in O(depth) and stages both the new Cut `PublishedManifest` and the incremental representation index (`RepArena::stage_into_tx`) in a single `WriteTransaction`. Both `McpServer::reopen` and `rollback_cut` verify the entire reachable Cut block closure fail-closed via ProtoArc 0.9.2 `verify_closure` before hydrating.
- **Speculative dry-runs with MultiRep splicing:** `preview_patch` runs a copy-on-write fork with zero storage writes and splices untouched JSON subtrees verbatim via `to_json_multirep`.
- **Server-authorized disclosure planes, watches, and offline proofs:** Session planes are enforced server-side via `with_authorized_planes`, `UseClassSieve`, and recursive `ProtoArc::select` projection; `resources/subscribe` wires onto `WatchSet` (emitting notifications on both commits and `rollback_cut`); and `verify_proof` validates canonical `ProofEnvelope`s offline while returning both the verified value and its proven field path.

## Tools

| Tool | Behavior |
|---|---|
| `put_record` | Validates and stores a `NoteRecord` at a new atomic Cut (persisting both state and MultiRep links in one transaction) and notifies subscribed `WatchSet` listeners. |
| `read_record` | Projects a record through the session's authorized disclosure plane (`public` or `confidential`) and optionally emits a canonical `ProofEnvelope` proving the record's `title` field. |
| `preview_patch` | Runs an isolated copy-on-write speculative fork with zero storage writes, runs MultiRep JSON splicing, and returns `base_root_hash`, `preview_root_hash`, and `subtrees_reused`. |
| `rollback_cut` | Hydrates and restores an earlier committed Cut, advancing head cleanly and notifying `WatchSet` subscribers whose watched records changed. |
| `verify_proof` | Verifies a base64-encoded canonical `ProofEnvelope` offline against a supplied root hash, returning validity, proven value, and `proven_path`. |

## Run and Test

```bash
cargo test -p protoarc-mcp-server-example
cargo run -p protoarc-mcp-server-example
```
