#!/bin/sh
set -eu
cd "$(dirname "$0")"
CARGO="${CARGO_HOME:-$HOME/.cargo}"
FLAGS="--remap-path-prefix=$PWD=."
for d in "$CARGO"/registry/src/*; do FLAGS="$FLAGS$(printf '\037')--remap-path-prefix=$d=deps"; done
export CARGO_ENCODED_RUSTFLAGS="$FLAGS"
cargo build --release --locked --target wasm32-unknown-unknown "$@"
OUT=target/wasm32-unknown-unknown/release/abium_web_miner.wasm
(sha256sum "$OUT" 2>/dev/null || shasum -a 256 "$OUT") | cut -d' ' -f1
