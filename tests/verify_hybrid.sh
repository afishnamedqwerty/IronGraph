#!/usr/bin/env bash
# Local verification. Rust dependencies must already be cached.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo fmt --manifest-path gatehouse/Cargo.toml -- --check
cargo clippy --offline --workspace --locked --all-targets -- -D warnings
cargo clippy --offline --locked --manifest-path gatehouse/Cargo.toml --all-targets -- -D warnings
cargo test --offline --workspace --locked
cargo test --offline --locked --manifest-path gatehouse/Cargo.toml
cargo build --offline --locked -p irongraph-server
IG_VERIFY_WORLDSIM=1 bash tests/hybrid_cli.sh
python3 tests/hybrid_http.py
bin=target/debug/irongraph-server
"$bin" verify-cedar
"$bin" equivalence-ci --worlds 5000
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
TINKER_MODE=--dry-run bash causal_factory/run_enterprise_factory.sh \
  causal_factory/examples/sample_enterprise_tier1_incidents.jsonl "$work/run"
"$bin" gate0-check --training-manifest "$work/run/tinker_model/training_manifest.yaml" \
  --production-manifest contracts/manifest.yaml
echo "Local hybrid checks passed"
