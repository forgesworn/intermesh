#!/bin/sh
set -eu

export CARGO_NET_OFFLINE=true
export CARGO_HOME="${CARGO_HOME:-/tmp/cargo}"
mkdir -p "$CARGO_HOME"
export TMPDIR="$PWD/target/tmp"
mkdir -p "$TMPDIR"

if [ -d /opt/forge-vendor ]; then
    cargo fmt --all -- --check
    cargo clippy --workspace --locked --offline --all-targets -- -D warnings \
        --config 'source.crates-io.replace-with="offline"' \
        --config 'source.offline.directory="/opt/forge-vendor"'
    cargo test --workspace --locked --offline \
        --config 'source.crates-io.replace-with="offline"' \
        --config 'source.offline.directory="/opt/forge-vendor"'
else
    cargo fmt --all -- --check
    cargo clippy --workspace --locked --offline --all-targets -- -D warnings
    cargo test --workspace --locked --offline
fi
