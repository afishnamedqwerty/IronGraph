#!/usr/bin/env bash
# Build from this checkout with both lockfiles. Set CARGO_NET_OFFLINE=true for an air-gapped build.
set -euo pipefail
cd "$(dirname "$0")/../.."
jobs=${CARGO_BUILD_JOBS:-3}
cargo build --release --locked -j "$jobs" --bin irongraph-server --bin ig_gatehouse_pep
cargo build --release --locked -j "$jobs" --manifest-path gatehouse/Cargo.toml --bin ig-receiver
target/release/irongraph-server verify-hybrid
target/release/irongraph-server verify-cedar
