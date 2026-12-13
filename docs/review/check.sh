#!/usr/bin/env bash
# Run from the repository root, with a fresh target directory and a locked workspace release build.
set -euo pipefail
release="${CARGO_TARGET_DIR:-target}/release"
args=()
for name in irongraph_{graph,contracts,cedar,calibrator}; do
    args+=(--extern "$name=$release/lib$name.rlib")
done
for name in serde_json jsonschema; do
    libs=("$release/deps/lib$name-"*.rlib)
    if [[ ${#libs[@]} != 1 || ! -f ${libs[0]} ]]; then
        echo "Use a clean CARGO_TARGET_DIR with a release workspace build for $name" >&2
        exit 1
    fi
    args+=(--extern "$name=${libs[0]}")
done
rustc --edition 2021 -O docs/review/check.rs -L "dependency=$release/deps" "${args[@]}" -o "$release/review-check"
"$release/review-check" causal_data/release_v2.1/{sft_verdict_*,rlvr_*,summarizer_*,eval_suites/*}.jsonl "$@"
