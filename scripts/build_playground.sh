#!/usr/bin/env sh
# Build the browser playground into ../lumvar-site/public/playground.
# Needs: rustup target add wasm32-unknown-unknown; cargo install wasm-bindgen-cli --version 0.2.130
set -e
cd "$(dirname "$0")/.."
SITE="${LUMVAR_SITE:-../lumvar-site}"
cargo build --target wasm32-unknown-unknown --release -p lumvar-wasm
wasm-bindgen --target web --no-typescript --out-dir "$SITE/public/playground" target/wasm32-unknown-unknown/release/lumvar_wasm.wasm
mkdir -p "$SITE/src/examples"
cp examples/*.lum "$SITE/src/examples/"
ls -la "$SITE/public/playground"
