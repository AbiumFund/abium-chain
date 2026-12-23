#!/bin/sh
# Builds the module for web pages and prints its SHA-256. Paths of this computer are kept out of the file, so that
# everybody who uses the same compiler gets the same bytes.
set -eu
cd "$(dirname "$0")"
CARGO="${CARGO_HOME:-$HOME/.cargo}"
# separated by the character 0x1f, because paths may contain spaces
FLAGS="--remap-path-prefix=$PWD=."
for d in "$CARGO"/registry/src/*; do FLAGS="$FLAGS$(printf '\037')--remap-path-prefix=$d=deps"; done
export CARGO_ENCODED_RUSTFLAGS="$FLAGS"
cargo build --release --locked --target wasm32-unknown-unknown "$@"
OUT=target/wasm32-unknown-unknown/release/abium_web_miner.wasm
(sha256sum "$OUT" 2>/dev/null || shasum -a 256 "$OUT") | cut -d' ' -f1
