#!/usr/bin/env bash
# Run from the patched ProtoArc repository. Write only to a new temporary directory.
set -euo pipefail
cd "$(dirname "$0")/../.."
ref=1ee408c72a6100e09f418b35ad3c51cb449eb197
scratch=$(mktemp -d "${TMPDIR:-/tmp}/map-parity.XXXXXXXX")
echo "Source snapshot and measurements in $scratch"
git archive "$ref" | tar -x -C "$scratch"
tree=crates/protoarc-tree
cp "$scratch/$tree/src/merkle_collection.rs" "$scratch/$tree/src/legacy_map.rs"
cp "$tree/src/merkle_collection.rs" "$tree/src/node.rs" "$scratch/$tree/src/"
cp "$tree/tests/compact_parity.rs" "$scratch/$tree/tests/"
cp "$tree/tests/v2_tree_and_map.rs" "$scratch/$tree/tests/"
if [[ -f Cargo.lock ]]; then cp Cargo.lock "$scratch/"; fi
echo 'pub mod legacy_map;' >> "$scratch/$tree/src/lib.rs"
mkdir -p "$scratch/$tree/examples"
cp paper/compact-map/compare.rs "$scratch/$tree/examples/"
cp paper/compact-map/summary.py "$scratch/"
cd "$scratch"
export CARGO_TARGET_DIR="$scratch/target"
cargo test --offline -p protoarc-tree -p protoarc-rule --features mmap
cargo build --offline --release -p protoarc-tree --example compare
for n in 1 2 3 4 5; do
    "$CARGO_TARGET_DIR/release/examples/compare" >"run-$n.csv"
done
python3 summary.py
