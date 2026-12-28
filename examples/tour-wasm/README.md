# ProtoArc Interactive Tour WebAssembly Runtime

`protoarc-tour-wasm` compiles ProtoArc 0.9.2 (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-view`, `protoarc-arcstar`, and `protoarc-layout`) directly to `wasm32-unknown-unknown` with zero `wasm-bindgen`, zero `serde_json`, and zero npm toolchain. It powers every live lab in [docs/protoarc-tour.html](../../docs/protoarc-tour.html) through a minimal JSON-over-linear-memory C ABI built on ProtoArc's own `protoarc_wire::json` parser and encoder.

## Rebuild the WASM Bundle

```bash
chmod +x examples/tour-wasm/build.sh
./examples/tour-wasm/build.sh
```

Then open [docs/protoarc-tour.html](../../docs/protoarc-tour.html) directly in any modern browser (or serve `docs/` with `python3 -m http.server`).

## Run Native Unit Tests

```bash
cargo test -p protoarc-tour-wasm
```
